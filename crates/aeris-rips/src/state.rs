//! TCP connection state machine (slice C.4c-3).
//!
//! [`arrive`] decides, for one received segment, the next [`TcpState`]
//! and the actions the connection engine owes it - the RFC 9293
//! section 3.10.7 "SEGMENT ARRIVES" pipeline, clean-room over the
//! pinned references:
//!
//! - State enum order and names: mipstack (`9a80a07`, MPL-2.0)
//!   `TCPState` iota order and `String()` parity.
//! - RST admission: the strict RFC 5961 verdict - exact match at
//!   RCV.NXT resets, the consumed-FIN exception `rcv_fin &&
//!   seq + 1 == rcv_nxt` resets, an in-window-but-not-exact reset
//!   draws a challenge ACK, everything else drops silently (mipstack
//!   established-path parity, the Linux `tcp_validate_incoming`
//!   shape). The Xray `cb0b20e` line-481 formula instead accepts any
//!   in-window RST (inclusive window test); that permissive form is
//!   rejected here: an on-path attacker spraying in-window sequence
//!   numbers could kill any connection, and the strict verdict
//!   interoperates with correct peers unchanged.
//! - Segment acceptability: RFC 9293 Table 6 in the mipstack
//!   `tcpSegmentAcceptable` wrapping form.
//! - Timestamp admission: the Xray `stamped` parity (the TS option is
//!   considered only at or below the last cumulative ACK sent).
//! - TIME-WAIT duration: twice the conventional 30-second MSL
//!   (mipstack `tcpTimeWaitDuration` parity, RFC 9293 section 3.10.8).
//!
//! # Scope: the ten reachable states
//!
//! The RFC 9293 machine has eleven states; LISTEN is excluded: the
//! Aeris TUN stack terminates connections at the SESSION-registry
//! level (C.7d1: [`crate::engine::Engine::passive`] constructs the
//! SYN-RECEIVED connection from the received SYN; the mipstack enum
//! agrees - its listener machinery lives outside the per-connection
//! states). The per-connection machine therefore never persists a
//! LISTEN state, and a passive SYN-RECEIVED cannot "return to LISTEN"
//! on a reset or a stray SYN: the connection is simply gone
//! (documented below).
//!
//! # Deliberate divergences (parity wins, documented)
//!
//! - SYN-RECEIVED reached by a PASSIVE open with a validated RST (or
//!   a stray new SYN) goes to CLOSED instead of back to LISTEN: there
//!   is no listener to return to. An ACTIVE-open SYN-RECEIVED (the
//!   simultaneous-open answer from SYN-SENT) follows the
//!   synchronized-state rules instead (RFC 9293 section 3.10.7.4
//!   fourth step); the engine tracks the origin (MUST-11) in
//!   [`ConnSnapshot::passive_open`]. A SYN whose sequence is exactly
//!   one below RCV.NXT is NOT stray: it re-sends the consumed peer SYN
//!   (the peer missed our handshake answer), so SYN-RECEIVED answers
//!   it with the handshake segment again and stays (Xray line-488
//!   parity - the loss-recovery path a terminating stack needs;
//!   C.7d1).
//! - A validated RST ends TIME-WAIT (RFC 9293 literal: "If the RST
//!   bit is set, then enter the CLOSED state"; validated = the strict
//!   verdict's Reset arm). mipstack instead keeps the RFC 1337
//!   protection unconditionally (it ignores every TIME-WAIT RST). The
//!   RFC text, RFC 5961 section 3.2 (TIME-WAIT counts among the
//!   synchronized states) and the Linux default (`tcp_rfc1337=0`)
//!   agree against the protection, so the literal rule wins here. An
//!   in-window TIME-WAIT RST draws the challenge ACK like any other
//!   synchronized state.
//! - mipstack additionally accepts a reset sitting exactly at the
//!   furthest retained receive-SACK end (its `acceptsResetException`
//!   SACK extension) and restricts the consumed-FIN exception to
//!   CLOSE-WAIT/LAST-ACK/CLOSING. The machine does not carry the
//!   out-of-order knowledge for the SACK extension; the state
//!   restriction is near-redundant here because a consumed FIN
//!   already places the connection in a close-related state.
//! - A stray SYN in the synchronized states draws a challenge ACK
//!   (RFC 5961; the references send their ordinary ACK - the same
//!   segment shape; the Xray lightweight lineage never challenges).
//!   A SYN in TIME-WAIT draws a challenge ACK too, without tuple
//!   replacement: accepting a new incarnation would need
//!   tuple-replacement machinery a dial-only stack does not have,
//!   and the RFC 6191/6299 timestamp heuristic rides on the full
//!   PAWS state this machine does not carry.
//! - TIME-WAIT retains the tuple for 2 * MSL; every ACK-flagged
//!   segment restarts the wait (the Linux-compat refresh mipstack
//!   follows for the retransmitted FIN, out-of-window ACKs, stray
//!   ACKs and SYN+ACK alike).
//! - An ACK beyond SND.NXT in a synchronized state draws a challenge
//!   ACK and drops (RFC 5961 section 5 shape; mipstack line 9522
//!   parity - the Xray lightweight lineage ignores such ACKs
//!   silently instead). The RFC 5961 lower bound
//!   `(SND.UNA - MAX.SND.WND) <= SEG.ACK` is not tracked: mipstack
//!   challenges ACKs older than that bound, this machine ignores
//!   every ACK at or below SND.UNA as a duplicate, which subsumes
//!   the blind-injection case for state purposes.
//! - The FIN step dispatches on the state AFTER the ACK step ran: the
//!   FIN-WAIT-1 "FIN acknowledged in this segment" case reaches
//!   TIME-WAIT through FIN-WAIT-2 (the ACK step moved the state
//!   first), so the FIN-WAIT-1 FIN arm always goes to CLOSING when it
//!   runs. Sequential processing makes the RFC text and the machine
//!   equivalent; no branch stays dead.
//! - URG is ignored by the machine (the urgent pointer joins the rx
//!   engine, C.4c-4); payload delivery likewise. The machine decides
//!   state and owes the engine the action list only.
//!
//! # Serial arithmetic
//!
//! All sequence comparisons go through [`seqnum::Value`] (RFC 1982
//! half-space rules); window distances use the wrapping raw form the
//! references compute on `uint32` words, valid within a half-space of
//! 2^31 around the receive window.

use crate::seqnum::{Size, Value};
use crate::tcp::Flags;

/// The conventional maximum segment lifetime: 30 seconds. TIME-WAIT
/// retains a completed tuple for twice this long (mipstack
/// `tcpTimeWaitDuration` parity).
pub const TCP_MSL_NS: u64 = 30 * 1_000_000_000;

/// TIME-WAIT duration: 2 * MSL = 60 seconds (RFC 9293 section 3.10.8
/// time-wait timeout; the engine arms its injected clock with this).
pub const TCP_TIME_WAIT_NS: u64 = 2 * TCP_MSL_NS;

/// One TCP connection state. The variant order mirrors the mipstack
/// `TCPState` iota; LISTEN is excluded (see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TcpState {
    /// No connection state remains.
    #[default]
    Closed,
    /// Passive handshake awaiting its final ACK.
    SynReceived,
    /// Active handshake awaiting a SYN-ACK.
    SynSent,
    /// Bidirectional data transfer.
    Established,
    /// The local FIN is not yet acknowledged.
    FinWait1,
    /// The local FIN is acknowledged; the peer remains open.
    FinWait2,
    /// The peer closed first.
    CloseWait,
    /// Simultaneous close awaiting the local FIN ACK.
    Closing,
    /// A locally sent FIN after the peer closed first.
    LastAck,
    /// Retained state after an active or simultaneous close.
    TimeWait,
}

impl TcpState {
    /// The conventional RFC 9293 state name (mipstack `String()`
    /// parity).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SynReceived => "SYN-RECEIVED",
            Self::SynSent => "SYN-SENT",
            Self::Established => "ESTABLISHED",
            Self::FinWait1 => "FIN-WAIT-1",
            Self::FinWait2 => "FIN-WAIT-2",
            Self::CloseWait => "CLOSE-WAIT",
            Self::Closing => "CLOSING",
            Self::LastAck => "LAST-ACK",
            Self::TimeWait => "TIME-WAIT",
            Self::Closed => "CLOSED",
        }
    }
}

/// The read-only slice of connection counters the transition rules
/// consume. The engine owns the mutable counters and applies the
/// actions of the returned [`Transition`].
#[derive(Debug, Clone, Copy)]
pub struct ConnSnapshot {
    /// The current state.
    pub state: TcpState,
    /// SND.UNA - the oldest unacknowledged sequence.
    pub snd_una: Value,
    /// SND.NXT - the next sequence to send.
    pub snd_nxt: Value,
    /// ISS - our initial sequence number (the SYN-SENT ACK bound).
    pub iss: Value,
    /// RCV.NXT - the next sequence to receive.
    pub rcv_nxt: Value,
    /// RCV.WND in bytes (window scale already applied).
    pub rcv_wnd: u32,
    /// A FIN was received (`rcvFin`): the consumed-FIN RST exception
    /// applies.
    pub rcv_fin: bool,
    /// The sequence our FIN occupies, once sent; the FIN-acked checks
    /// read it.
    pub fin_sent: Option<Value>,
    /// SYN-RECEIVED was reached by a PASSIVE open (RFC 9293 MUST-11:
    /// the engine records the origin - true for a TUN-side SYN, false
    /// when SYN-SENT answered a bare SYN).
    pub passive_open: bool,
}

/// The slice of a received segment the machine reads.
#[derive(Debug, Clone, Copy)]
pub struct SegmentView {
    /// SEG.SEQ.
    pub seq: Value,
    /// SEG.ACK (meaningful only with the ACK flag).
    pub ack: Value,
    /// Payload length in bytes - WITHOUT the SYN/FIN sequence-space
    /// consumption, which the machine handles itself (the mipstack
    /// established-admission convention).
    pub len: u32,
    /// The flag byte.
    pub flags: Flags,
}

/// What the engine owes the connection after one segment (see the
/// [`arrive`] docs for when each flag is set).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Actions {
    /// Send a SYN-ACK (the simultaneous-open answer).
    pub send_syn_ack: bool,
    /// Send a plain ACK.
    pub send_ack: bool,
    /// Send a RST (blind handshake ack, or the CLOSED-state response).
    pub send_rst: bool,
    /// Send an RFC 5961 challenge ACK (stray SYN, in-window RST, ack
    /// beyond SND.NXT).
    pub send_challenge_ack: bool,
    /// Start the TIME-WAIT timer (2 * MSL).
    pub start_time_wait: bool,
    /// Restart the TIME-WAIT timer (retransmitted peer FIN; any other
    /// ACK-flagged TIME-WAIT segment - the Linux-compat refresh the
    /// module docs describe).
    pub restart_time_wait: bool,
    /// The segment carried a SYN at the handshake edge: the engine
    /// sets RCV.NXT <- SEG.SEQ + 1.
    pub consume_syn: bool,
    /// The segment carried a FIN: the engine advances RCV.NXT by one.
    pub consume_fin: bool,
    /// The handshake completed: signal the engine/user.
    pub established: bool,
    /// The connection is gone (reset, refusal, close): signal the
    /// engine/user and flush the queues.
    pub closed: bool,
    /// An active open was refused (RST in SYN-SENT/SYN-RECEIVED with
    /// active origin).
    pub refused: bool,
    /// The ACK field was acceptable: the engine applies
    /// SND.UNA <- SEG.ACK and runs the window-update rules.
    pub apply_ack: bool,
}

/// The machine's answer for one segment: the next state and the owed
/// actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transition {
    /// The state after the segment.
    pub state: TcpState,
    /// What the engine owes.
    pub actions: Actions,
}

/// RFC 9293 Table 6 segment acceptability, in the mipstack
/// `tcpSegmentAcceptable` wrapping form: a zero window admits only a
/// zero-length segment exactly at RCV.NXT; otherwise the first or the
/// last sequence of the payload must fall inside
/// `[RCV.NXT, RCV.NXT + RCV.WND)`.
#[must_use]
pub fn segment_acceptable(seq: Value, len: u32, rcv_nxt: Value, rcv_wnd: u32) -> bool {
    if rcv_wnd == 0 {
        // Zero window: only a zero-length segment at the left edge.
        return len == 0 && seq == rcv_nxt;
    }
    // Wrapped distance RCV.NXT -> SEG.SEQ below the window: the first
    // sequence is inside.
    if rcv_nxt.size(seq).raw() < rcv_wnd {
        return true;
    }
    // Otherwise a nonempty segment whose LAST sequence falls inside
    // still straddles into the window.
    len != 0 && rcv_nxt.size(seq.add(Size::from_raw(len - 1))).raw() < rcv_wnd
}

/// The outcome of RST admission, the RFC 5961 section 3 shape: the
/// connection ends, the peer gets a challenge ACK, or the segment is
/// dropped in silence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RstVerdict {
    /// Reset the connection: the RST sits exactly at RCV.NXT, or at
    /// the consumed FIN's sequence (the peer aborted right after its
    /// FIN - the mipstack consumed-FIN exception shape).
    Reset,
    /// In-window but not exact: challenge ACK and retain (RFC 5961
    /// step 3 - a blind reset must not kill the connection).
    Challenge,
    /// Outside the window and not the FIN exception: drop silently
    /// (RFC 5961 step 1).
    Drop,
}

/// RST admission (the strict verdict; see the module docs for the
/// rejected permissive Xray form). The window test uses the RFC 9293
/// Table 6 half-open window `[RCV.NXT, RCV.NXT + RCV.WND)`; the exact
/// edge and the consumed-FIN exception bypass it.
#[must_use]
pub fn rst_verdict(seq: Value, rcv_nxt: Value, rcv_wnd: u32, rcv_fin: bool) -> RstVerdict {
    // Step 2: an exact match at the receive edge always resets.
    if seq == rcv_nxt {
        return RstVerdict::Reset;
    }
    // The consumed-FIN exception: the peer aborted with FIN-then-RST
    // at the same sequence. mipstack restricts it to the close states
    // and adds a receive-SACK extension (module docs).
    if rcv_fin && seq.add(Size::from_raw(1)) == rcv_nxt {
        return RstVerdict::Reset;
    }
    // Step 3 vs step 1: inside the window challenges, outside drops.
    if seq.in_window(rcv_nxt, Size::from_raw(rcv_wnd)) {
        RstVerdict::Challenge
    } else {
        RstVerdict::Drop
    }
}

/// Timestamp admission (the Xray `stamped` parity): the TS option is
/// considered only for segments at or below the last cumulative ACK
/// sent (`rcvAcked`); newer segments' timestamps do not move the echo
/// value. The engine keeps the newest admitted TS as the echo.
#[must_use]
pub fn stamp_acceptable(seq: Value, rcv_acked: Value) -> bool {
    !seq.greater_than(rcv_acked)
}

/// FIN acknowledged by `ack`: the FIN occupies one sequence number
/// (RFC 9293 section 3.4), so any ack strictly past it covers it.
fn fin_acked(conn: &ConnSnapshot, ack: Value) -> bool {
    conn.fin_sent.is_some_and(|fin| fin.less_than(ack))
}

/// The RFC 9293 section 3.10.7 pipeline for one segment in the given
/// state. The engine applies the actions and the counter changes they
/// describe; the machine never mutates the snapshot.
#[must_use]
pub fn arrive(conn: &ConnSnapshot, seg: &SegmentView) -> Transition {
    match conn.state {
        TcpState::Closed => arrive_closed(seg),
        TcpState::SynSent => arrive_syn_sent(conn, seg),
        TcpState::SynReceived => arrive_syn_received(conn, seg),
        TcpState::TimeWait => arrive_time_wait(conn, seg),
        TcpState::Established
        | TcpState::FinWait1
        | TcpState::FinWait2
        | TcpState::CloseWait
        | TcpState::Closing
        | TcpState::LastAck => arrive_synchronized(conn, seg),
    }
}

/// CLOSED: an RST is discarded; anything else provokes a reset whose
/// sequence values make it acceptable to the sender (RFC 9293
/// section 3.10.7.1). The state never changes.
fn arrive_closed(seg: &SegmentView) -> Transition {
    let mut actions = Actions::default();
    if !seg.flags.contains(Flags::RST) {
        actions.send_rst = true;
    }
    Transition {
        state: TcpState::Closed,
        actions,
    }
}

/// SYN-SENT (RFC 9293 section 3.10.7.3): first the ACK bound, then
/// RST, then the SYN bit. SND.UNA equals ISS here - the segment's
/// acceptable ACK is what advances it.
fn arrive_syn_sent(conn: &ConnSnapshot, seg: &SegmentView) -> Transition {
    let rst = seg.flags.contains(Flags::RST);
    let ack_on = seg.flags.contains(Flags::ACK);
    // First: the ACK bound. SEG.ACK <= ISS or SEG.ACK > SND.NXT is a
    // blind ack.
    let ack_ok = ack_on && seg.ack.greater_than(conn.iss) && !seg.ack.greater_than(conn.snd_nxt);
    if ack_on && !ack_ok {
        let mut actions = Actions::default();
        if !rst {
            // Tell the peer about the blind ack; stay in SYN-SENT.
            actions.send_rst = true;
        }
        // A reset riding a blind ack is dropped silently.
        return Transition {
            state: conn.state,
            actions,
        };
    }
    // Second: the RST bit. With an acceptable ack the connection was
    // refused; without one the segment simply drops.
    if rst {
        let mut actions = Actions::default();
        if ack_ok {
            actions.closed = true;
            actions.refused = true;
            return Transition {
                state: TcpState::Closed,
                actions,
            };
        }
        return Transition {
            state: conn.state,
            actions,
        };
    }
    // Fourth: the SYN bit (reached only with an acceptable ack or no
    // ack at all).
    if seg.flags.contains(Flags::SYN) {
        let mut actions = Actions {
            consume_syn: true,
            ..Default::default()
        };
        if ack_ok {
            // Our SYN has been acknowledged: synchronized state, and
            // the ACK of the peer's SYN goes out. SND.UNA advances
            // to SEG.ACK (RFC 9293 section 3.10.7.3 fourth step).
            actions.established = true;
            actions.send_ack = true;
            actions.apply_ack = true;
            return Transition {
                state: TcpState::Established,
                actions,
            };
        }
        // Simultaneous open (RFC 9293 Figure 7, MUST-10): answer the
        // bare SYN with a SYN-ACK. The engine records the ACTIVE
        // origin of this SYN-RECEIVED (MUST-11).
        actions.send_syn_ack = true;
        return Transition {
            state: TcpState::SynReceived,
            actions,
        };
    }
    // Fifth: neither SYN nor RST - drop.
    Transition {
        state: conn.state,
        actions: Actions::default(),
    }
}

/// SYN-RECEIVED: the passive handshake awaiting its final ACK. The
/// admission pipeline runs first; the ACK step either completes the
/// handshake or answers a blind ack with a reset. A FIN riding an
/// acceptable ack reaches the FIN step in ESTABLISHED (the state
/// moved first) and lands in CLOSE-WAIT.
fn arrive_syn_received(conn: &ConnSnapshot, seg: &SegmentView) -> Transition {
    // RST first (the strict verdict; see the module docs).
    if seg.flags.contains(Flags::RST) {
        let mut actions = Actions::default();
        match rst_verdict(seg.seq, conn.rcv_nxt, conn.rcv_wnd, conn.rcv_fin) {
            RstVerdict::Reset => {
                actions.closed = true;
                if !conn.passive_open {
                    // Active origin: the connection was refused.
                    actions.refused = true;
                }
                // A passive open would return to LISTEN; a dial-only
                // stack has no listener to return to (module docs).
                return Transition {
                    state: TcpState::Closed,
                    actions,
                };
            }
            RstVerdict::Challenge => {
                actions.send_challenge_ack = true;
                return Transition {
                    state: conn.state,
                    actions,
                };
            }
            RstVerdict::Drop => {
                return Transition {
                    state: conn.state,
                    actions,
                };
            }
        }
    }
    // A retransmitted peer SYN (its sequence exactly one below RCV.NXT
    // - the consumed SYN the peer re-sends because our handshake answer
    // went missing): answer again, STAY in SYN-RECEIVED (Xray line-488
    // parity: `!established && seq+1 == rcvNxt`; the loss-recovery path
    // a terminating stack needs). The check runs BEFORE the Table 6
    // gate: the consumed SYN sits entirely behind RCV.NXT by
    // construction, and the reference runs its SYN handling ahead of
    // any acceptability logic.
    if seg.flags.contains(Flags::SYN) && seg.seq.add(Size::from_raw(1)) == conn.rcv_nxt {
        return Transition {
            state: conn.state,
            actions: Actions {
                send_syn_ack: true,
                ..Default::default()
            },
        };
    }
    // Sequence acceptability (Table 6).
    if !segment_acceptable(seg.seq, seg.len, conn.rcv_nxt, conn.rcv_wnd) {
        let actions = Actions {
            send_ack: true,
            ..Default::default()
        };
        return Transition {
            state: conn.state,
            actions,
        };
    }
    // SYN bit: a stray NEW SYN (the retransmission edge above already
    // returned). Passive origin -> gone (no LISTEN to return to);
    // active origin -> synchronized-state challenge.
    if seg.flags.contains(Flags::SYN) {
        let mut actions = Actions::default();
        if conn.passive_open {
            actions.closed = true;
            return Transition {
                state: TcpState::Closed,
                actions,
            };
        }
        actions.send_challenge_ack = true;
        return Transition {
            state: conn.state,
            actions,
        };
    }
    // ACK bit off: drop (RFC literal, Xray line-502 parity).
    if !seg.flags.contains(Flags::ACK) {
        return Transition {
            state: conn.state,
            actions: Actions::default(),
        };
    }
    // The ACK bound: SND.UNA < SEG.ACK <= SND.NXT completes the
    // handshake; anything else answers a reset.
    let mut actions = Actions::default();
    if seg.ack.less_than_or_equal(conn.snd_una) || seg.ack.greater_than(conn.snd_nxt) {
        actions.send_rst = true;
        return Transition {
            state: conn.state,
            actions,
        };
    }
    actions.established = true;
    actions.apply_ack = true;
    // FIN step in the state the segment moved us to.
    fin_step(seg, TcpState::Established, actions)
}

/// The synchronized states (ESTABLISHED through LAST-ACK): the shared
/// admission pipeline (RST, Table 6, stray SYN, ACK bound), then the
/// per-state ACK effects, then the FIN step.
fn arrive_synchronized(conn: &ConnSnapshot, seg: &SegmentView) -> Transition {
    let mut state = conn.state;
    // RST admission (the strict verdict, module docs).
    if seg.flags.contains(Flags::RST) {
        let mut actions = Actions::default();
        match rst_verdict(seg.seq, conn.rcv_nxt, conn.rcv_wnd, conn.rcv_fin) {
            RstVerdict::Reset => {
                actions.closed = true;
                return Transition {
                    state: TcpState::Closed,
                    actions,
                };
            }
            RstVerdict::Challenge => {
                actions.send_challenge_ack = true;
                return Transition { state, actions };
            }
            RstVerdict::Drop => {
                return Transition { state, actions };
            }
        }
    }
    // Sequence acceptability (Table 6): an unacceptable segment
    // elicits a plain ACK and drops. Divergence from the reference,
    // which acknowledges unconditionally (input 522-524: acknowledge()
    // runs before receive() with no sequence gate): a closing ACK
    // riding a sequence-unacceptable segment (a retransmitted peer
    // FIN, say) is dropped here; the FIN retransmit grid and the RST
    // backstop bound the stall (C.4c-5 journal).
    if !segment_acceptable(seg.seq, seg.len, conn.rcv_nxt, conn.rcv_wnd) {
        let actions = Actions {
            send_ack: true,
            ..Default::default()
        };
        return Transition { state, actions };
    }
    // Stray SYN in a synchronized state: challenge and drop
    // (RFC 5961).
    if seg.flags.contains(Flags::SYN) {
        let actions = Actions {
            send_challenge_ack: true,
            ..Default::default()
        };
        return Transition { state, actions };
    }
    // ACK bit off: drop (RFC literal, Xray line-502 parity).
    if !seg.flags.contains(Flags::ACK) {
        return Transition {
            state,
            actions: Actions::default(),
        };
    }
    // The ACK bound and the duplicate rule.
    let mut actions = Actions::default();
    if seg.ack.greater_than(conn.snd_nxt) {
        // Acks what was never sent: challenge and drop.
        actions.send_challenge_ack = true;
        return Transition { state, actions };
    }
    if seg.ack.less_than_or_equal(conn.snd_una) {
        // Duplicate: ignored for the counters; the FIN step still
        // runs on the unchanged state.
        return fin_step(seg, state, actions);
    }
    actions.apply_ack = true;
    // Per-state ACK effects. "Perhaps in this segment": the FIN-acked
    // checks read the segment's own ack; a failed guard falls through
    // to the catch-all and the state stays.
    match state {
        TcpState::FinWait1 if fin_acked(conn, seg.ack) => {
            state = TcpState::FinWait2;
        }
        TcpState::Closing if fin_acked(conn, seg.ack) => {
            state = TcpState::TimeWait;
            actions.start_time_wait = true;
        }
        TcpState::LastAck if fin_acked(conn, seg.ack) => {
            actions.closed = true;
            return Transition {
                state: TcpState::Closed,
                actions,
            };
        }
        // ESTABLISHED, FIN-WAIT-2, CLOSE-WAIT, and the close states
        // whose FIN this segment does not acknowledge yet: counters
        // only.
        _ => {}
    }
    fin_step(seg, state, actions)
}

/// The FIN step (RFC 9293 section 3.10.7.4 eighth step) on the state
/// the earlier steps left. The FIN consumes one sequence number and
/// is acknowledged; the per-state consequences follow. FIN-WAIT-1
/// always reaches CLOSING here: the "FIN acknowledged in this
/// segment" case already moved through FIN-WAIT-2 in the ACK step
/// (module docs), and its FIN step then arms TIME-WAIT.
fn fin_step(seg: &SegmentView, state: TcpState, mut actions: Actions) -> Transition {
    if !seg.flags.contains(Flags::FIN) {
        return Transition { state, actions };
    }
    actions.consume_fin = true;
    actions.send_ack = true;
    let state = match state {
        TcpState::Established => TcpState::CloseWait,
        TcpState::FinWait1 => TcpState::Closing,
        TcpState::FinWait2 => {
            actions.start_time_wait = true;
            TcpState::TimeWait
        }
        // CLOSE-WAIT, CLOSING and LAST-ACK remain, re-acknowledged.
        // The TIME-WAIT edge (the ACK step moved a CLOSING connection
        // into TIME-WAIT and this very segment also carries a FIN flag
        // at a fresh position) re-acknowledges too: the ACK step
        // already armed the wait, so no second start is owed.
        other => other,
    };
    Transition { state, actions }
}

/// TIME-WAIT: the retained tuple. A validated RST ends it (RFC
/// literal, module docs); a stray SYN draws a challenge (no tuple
/// replacement in a dial-only stack); a retransmitted peer FIN is
/// acknowledged and restarts the 2 * MSL wait; every other
/// ACK-flagged segment restarts the wait too (the Linux-compat
/// refresh, module docs); everything else either elicits a plain ACK
/// or, for the pure ACK at RCV.NXT, nothing.
fn arrive_time_wait(conn: &ConnSnapshot, seg: &SegmentView) -> Transition {
    // RST admission (the strict verdict; TIME-WAIT counts among the
    // synchronized states for RFC 5961 purposes).
    if seg.flags.contains(Flags::RST) {
        let mut actions = Actions::default();
        match rst_verdict(seg.seq, conn.rcv_nxt, conn.rcv_wnd, conn.rcv_fin) {
            RstVerdict::Reset => {
                actions.closed = true;
                return Transition {
                    state: TcpState::Closed,
                    actions,
                };
            }
            RstVerdict::Challenge => {
                actions.send_challenge_ack = true;
                return Transition {
                    state: conn.state,
                    actions,
                };
            }
            RstVerdict::Drop => {
                return Transition {
                    state: conn.state,
                    actions,
                };
            }
        }
    }
    // Stray SYN: challenge and retain. An ACK-flagged SYN also
    // restarts the wait (the Linux-compat refresh).
    if seg.flags.contains(Flags::SYN) {
        let actions = Actions {
            send_challenge_ack: true,
            restart_time_wait: seg.flags.contains(Flags::ACK),
            ..Default::default()
        };
        return Transition {
            state: conn.state,
            actions,
        };
    }
    // Retransmitted peer FIN: seq + payload + 1 == RCV.NXT means the
    // FIN itself sits just below the left edge (the mipstack
    // retransmittedFIN form, wrapping arithmetic and all; the ACK
    // flag is required there too). Accepted even at a zero window:
    // the FIN consumes sequence space but carries no data, and
    // dropping it would defer the wait's end to the peer's RTO.
    if seg.flags.contains(Flags::FIN)
        && seg.flags.contains(Flags::ACK)
        && seg.seq.size(conn.rcv_nxt).raw() == seg.len.wrapping_add(1)
    {
        let actions = Actions {
            send_ack: true,
            restart_time_wait: true,
            ..Default::default()
        };
        return Transition {
            state: conn.state,
            actions,
        };
    }
    // Everything else: Table 6 decides. An ACK-flagged segment
    // restarts the wait even outside the window (Linux compat).
    let mut actions = Actions::default();
    if !segment_acceptable(seg.seq, seg.len, conn.rcv_nxt, conn.rcv_wnd) {
        if seg.flags.contains(Flags::ACK) {
            actions.restart_time_wait = true;
        }
        actions.send_ack = true;
        return Transition {
            state: conn.state,
            actions,
        };
    }
    if seg.flags.contains(Flags::ACK) {
        actions.restart_time_wait = true;
    }
    // An acceptable segment gets a plain ACK - except the pure ACK at
    // RCV.NXT with no payload, which needs no response (the mipstack
    // refinement; RFC 9293: an unacceptable segment elicits only an
    // empty ACK).
    if !(seg.flags.contains(Flags::ACK) && seg.seq == conn.rcv_nxt && seg.len == 0) {
        actions.send_ack = true;
    }
    Transition {
        state: conn.state,
        actions,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(raw: u32) -> Value {
        Value::from_raw(raw)
    }

    /// A representative snapshot: send side [100, 200), receive edge
    /// 300 with a 100-byte window, passive open, no FIN anywhere.
    fn conn(state: TcpState) -> ConnSnapshot {
        ConnSnapshot {
            state,
            snd_una: v(100),
            snd_nxt: v(200),
            iss: v(100),
            rcv_nxt: v(300),
            rcv_wnd: 100,
            rcv_fin: false,
            fin_sent: None,
            passive_open: true,
        }
    }

    fn seg(flags: Flags, seq: u32, len: u32, ack: u32) -> SegmentView {
        SegmentView {
            seq: v(seq),
            ack: v(ack),
            len,
            flags,
        }
    }

    // ==================== state names ====================

    #[test]
    fn state_names_match_rfc_conventions() {
        assert_eq!(TcpState::Closed.as_str(), "CLOSED");
        assert_eq!(TcpState::SynReceived.as_str(), "SYN-RECEIVED");
        assert_eq!(TcpState::SynSent.as_str(), "SYN-SENT");
        assert_eq!(TcpState::Established.as_str(), "ESTABLISHED");
        assert_eq!(TcpState::FinWait1.as_str(), "FIN-WAIT-1");
        assert_eq!(TcpState::FinWait2.as_str(), "FIN-WAIT-2");
        assert_eq!(TcpState::CloseWait.as_str(), "CLOSE-WAIT");
        assert_eq!(TcpState::Closing.as_str(), "CLOSING");
        assert_eq!(TcpState::LastAck.as_str(), "LAST-ACK");
        assert_eq!(TcpState::TimeWait.as_str(), "TIME-WAIT");
        // The default is the stateless one.
        assert_eq!(TcpState::default(), TcpState::Closed);
    }

    #[test]
    fn time_wait_is_twice_the_msl() {
        assert_eq!(TCP_TIME_WAIT_NS, 60 * 1_000_000_000);
        assert_eq!(TCP_TIME_WAIT_NS, 2 * TCP_MSL_NS);
    }

    // ==================== CLOSED ====================

    #[test]
    fn closed_discards_rst() {
        let c = conn(TcpState::Closed);
        let t = arrive(&c, &seg(Flags::RST, 300, 0, 0));
        assert_eq!(t.state, TcpState::Closed);
        assert_eq!(t.actions, Actions::default());
    }

    #[test]
    fn closed_provokes_reset_for_anything_else() {
        let c = conn(TcpState::Closed);
        for flags in [Flags::ACK, Flags::SYN, Flags::FIN] {
            let t = arrive(&c, &seg(flags, 300, 10, 400));
            assert_eq!(t.state, TcpState::Closed);
            assert!(t.actions.send_rst, "{flags}");
        }
    }

    // ==================== SYN-SENT ====================

    #[test]
    fn syn_sent_blind_ack_answers_rst() {
        // SEG.ACK <= ISS: blind.
        let c = conn(TcpState::SynSent);
        let t = arrive(&c, &seg(Flags::ACK, 300, 0, 100));
        assert_eq!(t.state, TcpState::SynSent);
        assert!(t.actions.send_rst);
        // Also above SND.NXT.
        let t = arrive(&c, &seg(Flags::ACK, 300, 0, 201));
        assert!(t.actions.send_rst);
        assert_eq!(t.state, TcpState::SynSent);
    }

    #[test]
    fn syn_sent_blind_ack_with_rst_drops_silently() {
        let c = conn(TcpState::SynSent);
        let t = arrive(&c, &seg(Flags::ACK | Flags::RST, 300, 0, 100));
        assert_eq!(t.state, TcpState::SynSent);
        assert_eq!(t.actions, Actions::default());
    }

    #[test]
    fn syn_sent_rst_with_acceptable_ack_refuses() {
        // SND.UNA < SEG.ACK <= SND.NXT here means ack = 101 = ISS+1.
        let c = conn(TcpState::SynSent);
        let t = arrive(&c, &seg(Flags::ACK | Flags::RST, 300, 0, 101));
        assert_eq!(t.state, TcpState::Closed);
        assert!(t.actions.closed);
        assert!(t.actions.refused);
    }

    #[test]
    fn syn_sent_rst_without_ack_drops() {
        let c = conn(TcpState::SynSent);
        let t = arrive(&c, &seg(Flags::RST, 300, 0, 0));
        assert_eq!(t.state, TcpState::SynSent);
        assert_eq!(t.actions, Actions::default());
    }

    #[test]
    fn syn_sent_syn_ack_completes_the_handshake() {
        let c = conn(TcpState::SynSent);
        // ACK = 101 acks our SYN (ISS = 100); SND.NXT = 101 would be
        // the bound, but the snapshot carries 200 - the machine only
        // needs ack > ISS and ack <= SND.NXT.
        let t = arrive(&c, &seg(Flags::SYN | Flags::ACK, 300, 0, 101));
        assert_eq!(t.state, TcpState::Established);
        assert!(t.actions.established);
        assert!(t.actions.send_ack);
        assert!(t.actions.consume_syn);
        // SND.UNA advances to SEG.ACK (RFC 9293 section 3.10.7.3
        // fourth step): the engine applies the ack like any other.
        assert!(t.actions.apply_ack);
    }

    #[test]
    fn syn_sent_bare_syn_is_simultaneous_open() {
        let c = conn(TcpState::SynSent);
        let t = arrive(&c, &seg(Flags::SYN, 300, 0, 0));
        assert_eq!(t.state, TcpState::SynReceived);
        assert!(t.actions.send_syn_ack);
        assert!(t.actions.consume_syn);
    }

    #[test]
    fn syn_sent_without_syn_or_rst_drops() {
        let c = conn(TcpState::SynSent);
        // ACK off, no SYN/RST: fifth step drops.
        let t = arrive(&c, &seg(Flags::PSH, 300, 10, 0));
        assert_eq!(t.state, TcpState::SynSent);
        assert_eq!(t.actions, Actions::default());
        // Acceptable ACK without SYN: also drops (the advance happens
        // only in the SYN step).
        let t = arrive(&c, &seg(Flags::ACK, 300, 0, 101));
        assert_eq!(t.state, TcpState::SynSent);
        assert_eq!(t.actions, Actions::default());
    }

    // ==================== SYN-RECEIVED ====================

    #[test]
    fn syn_received_rst_passive_goes_closed_without_refusal() {
        let c = conn(TcpState::SynReceived);
        let t = arrive(&c, &seg(Flags::RST, 300, 0, 0));
        assert_eq!(t.state, TcpState::Closed);
        assert!(t.actions.closed);
        assert!(!t.actions.refused);
    }

    #[test]
    fn syn_received_rst_active_origin_refuses() {
        let mut c = conn(TcpState::SynReceived);
        c.passive_open = false;
        let t = arrive(&c, &seg(Flags::RST, 300, 0, 0));
        assert_eq!(t.state, TcpState::Closed);
        assert!(t.actions.closed);
        assert!(t.actions.refused);
    }

    #[test]
    fn syn_received_rst_out_of_window_drops() {
        let c = conn(TcpState::SynReceived);
        // Distance 200 > window 100, no FIN consumed.
        let t = arrive(&c, &seg(Flags::RST, 500, 0, 0));
        assert_eq!(t.state, TcpState::SynReceived);
        assert_eq!(t.actions, Actions::default());
    }

    #[test]
    fn syn_received_rst_at_consumed_fin_admits() {
        let mut c = conn(TcpState::SynReceived);
        c.rcv_fin = true;
        // seq + 1 == rcv_nxt: the consumed FIN's sequence.
        let t = arrive(&c, &seg(Flags::RST, 299, 0, 0));
        assert_eq!(t.state, TcpState::Closed);
        assert!(t.actions.closed);
    }

    #[test]
    fn syn_received_rst_in_window_challenges() {
        let c = conn(TcpState::SynReceived);
        // In-window but not exact (RFC 5961 step 3): challenge and
        // retain the handshake.
        let t = arrive(&c, &seg(Flags::RST, 350, 0, 0));
        assert_eq!(t.state, TcpState::SynReceived);
        assert!(t.actions.send_challenge_ack);
    }

    #[test]
    fn syn_received_unacceptable_segment_answers_ack() {
        let c = conn(TcpState::SynReceived);
        // Beyond the window edge, zero length: unacceptable.
        let t = arrive(&c, &seg(Flags::ACK, 500, 0, 101));
        assert_eq!(t.state, TcpState::SynReceived);
        assert!(t.actions.send_ack);
    }

    #[test]
    fn syn_received_stray_syn_passive_is_gone() {
        let c = conn(TcpState::SynReceived);
        let t = arrive(&c, &seg(Flags::SYN, 300, 0, 0));
        assert_eq!(t.state, TcpState::Closed);
        assert!(t.actions.closed);
    }

    #[test]
    fn syn_received_stray_syn_active_challenges() {
        let mut c = conn(TcpState::SynReceived);
        c.passive_open = false;
        let t = arrive(&c, &seg(Flags::SYN, 300, 0, 0));
        assert_eq!(t.state, TcpState::SynReceived);
        assert!(t.actions.send_challenge_ack);
    }

    #[test]
    fn syn_received_retransmitted_syn_answers_again_passive() {
        // The consumed peer SYN sits exactly one below RCV.NXT (the
        // fixture receives edge 300, so the retransmission carries
        // 299): the peer missed our handshake answer - answer again,
        // STAY in SYN-RECEIVED (Xray line-488 parity, C.7d1).
        let c = conn(TcpState::SynReceived);
        let t = arrive(&c, &seg(Flags::SYN, 299, 0, 0));
        assert_eq!(t.state, TcpState::SynReceived);
        assert!(t.actions.send_syn_ack);
        assert!(!t.actions.closed);
    }

    #[test]
    fn syn_received_retransmitted_syn_answers_again_active_origin() {
        // The retransmission check precedes the origin branch (the
        // reference line-488 condition carries no origin test).
        let mut c = conn(TcpState::SynReceived);
        c.passive_open = false;
        let t = arrive(&c, &seg(Flags::SYN, 299, 0, 0));
        assert_eq!(t.state, TcpState::SynReceived);
        assert!(t.actions.send_syn_ack);
        assert!(!t.actions.send_challenge_ack);
    }

    #[test]
    fn syn_received_ack_off_drops() {
        let c = conn(TcpState::SynReceived);
        let t = arrive(&c, &seg(Flags::PSH, 300, 10, 0));
        assert_eq!(t.state, TcpState::SynReceived);
        assert_eq!(t.actions, Actions::default());
    }

    #[test]
    fn syn_received_blind_ack_answers_rst() {
        let c = conn(TcpState::SynReceived);
        // At or below SND.UNA.
        let t = arrive(&c, &seg(Flags::ACK, 300, 0, 100));
        assert_eq!(t.state, TcpState::SynReceived);
        assert!(t.actions.send_rst);
        // Beyond SND.NXT.
        let t = arrive(&c, &seg(Flags::ACK, 300, 0, 201));
        assert!(t.actions.send_rst);
    }

    #[test]
    fn syn_received_acceptable_ack_establishes() {
        let c = conn(TcpState::SynReceived);
        let t = arrive(&c, &seg(Flags::ACK, 300, 0, 150));
        assert_eq!(t.state, TcpState::Established);
        assert!(t.actions.established);
        assert!(t.actions.apply_ack);
    }

    #[test]
    fn syn_received_fin_with_good_ack_lands_close_wait() {
        // The ACK step moves to ESTABLISHED first; the FIN step then
        // applies the ESTABLISHED rule (module docs).
        let c = conn(TcpState::SynReceived);
        let t = arrive(&c, &seg(Flags::FIN | Flags::ACK, 300, 0, 150));
        assert_eq!(t.state, TcpState::CloseWait);
        assert!(t.actions.established);
        assert!(t.actions.apply_ack);
        assert!(t.actions.consume_fin);
        assert!(t.actions.send_ack);
    }

    // ==================== synchronized: admission ====================

    #[test]
    fn established_rst_in_window_challenges() {
        let c = conn(TcpState::Established);
        // In-window but not exact (RFC 5961 step 3): a blind reset
        // must not kill the connection - challenge and retain.
        let t = arrive(&c, &seg(Flags::RST, 350, 0, 0));
        assert_eq!(t.state, TcpState::Established);
        assert!(t.actions.send_challenge_ack);
        // The last in-window sequence challenges too.
        let t = arrive(&c, &seg(Flags::RST, 399, 0, 0));
        assert_eq!(t.state, TcpState::Established);
        assert!(t.actions.send_challenge_ack);
    }

    #[test]
    fn established_rst_at_rcv_nxt_resets() {
        let c = conn(TcpState::Established);
        let t = arrive(&c, &seg(Flags::RST, 300, 0, 0));
        assert_eq!(t.state, TcpState::Closed);
    }

    #[test]
    fn established_rst_at_window_edge_drops() {
        // The window edge is exclusive (Table 6 half-open): a reset
        // at RCV.NXT + RCV.WND drops silently (RFC 5961 step 1).
        let c = conn(TcpState::Established);
        let t = arrive(&c, &seg(Flags::RST, 400, 0, 0));
        assert_eq!(t.state, TcpState::Established);
        assert_eq!(t.actions, Actions::default());
    }

    #[test]
    fn established_rst_at_consumed_fin_admits() {
        let mut c = conn(TcpState::Established);
        c.rcv_fin = true;
        // seq + 1 == rcv_nxt: the consumed FIN's sequence, below the
        // window edge - the peer aborted right after its FIN.
        let t = arrive(&c, &seg(Flags::RST, 299, 0, 0));
        assert_eq!(t.state, TcpState::Closed);
        assert!(t.actions.closed);
    }

    #[test]
    fn established_rst_out_of_window_drops() {
        let c = conn(TcpState::Established);
        let t = arrive(&c, &seg(Flags::RST, 500, 0, 0));
        assert_eq!(t.state, TcpState::Established);
        assert_eq!(t.actions, Actions::default());
    }

    #[test]
    fn established_unacceptable_data_elicits_ack() {
        let c = conn(TcpState::Established);
        // First sequence beyond the window, zero length: unacceptable.
        let t = arrive(&c, &seg(Flags::ACK | Flags::PSH, 500, 0, 150));
        assert_eq!(t.state, TcpState::Established);
        assert!(t.actions.send_ack);
    }

    #[test]
    fn established_zero_window_admits_only_exact_empty() {
        let mut c = conn(TcpState::Established);
        c.rcv_wnd = 0;
        // Zero length at RCV.NXT: acceptable; the ack is a duplicate
        // (== SND.UNA), so nothing happens.
        let t = arrive(&c, &seg(Flags::ACK, 300, 0, 100));
        assert_eq!(t.state, TcpState::Established);
        assert_eq!(t.actions, Actions::default());
        // Zero length below RCV.NXT: unacceptable.
        let t = arrive(&c, &seg(Flags::ACK, 299, 0, 100));
        assert!(t.actions.send_ack);
        // Payload with a zero window: never acceptable.
        let t = arrive(&c, &seg(Flags::ACK | Flags::PSH, 300, 10, 100));
        assert!(t.actions.send_ack);
    }

    #[test]
    fn established_straddling_segment_is_admitted() {
        // Window [300, 400): seq 250 with 60 payload bytes ends at
        // 309 - the last sequence falls inside.
        let c = conn(TcpState::Established);
        let t = arrive(&c, &seg(Flags::ACK | Flags::PSH, 250, 60, 100));
        assert_eq!(t.state, TcpState::Established);
        // Duplicate ack, no FIN: nothing owed.
        assert_eq!(t.actions, Actions::default());
    }

    #[test]
    fn established_stray_syn_challenges() {
        let c = conn(TcpState::Established);
        let t = arrive(&c, &seg(Flags::SYN, 300, 0, 0));
        assert_eq!(t.state, TcpState::Established);
        assert!(t.actions.send_challenge_ack);
    }

    #[test]
    fn established_ack_off_drops() {
        let c = conn(TcpState::Established);
        let t = arrive(&c, &seg(Flags::PSH, 300, 10, 0));
        assert_eq!(t.state, TcpState::Established);
        assert_eq!(t.actions, Actions::default());
    }

    // ==================== synchronized: ACK rules ====================

    #[test]
    fn established_ack_beyond_nxt_challenges() {
        let c = conn(TcpState::Established);
        let t = arrive(&c, &seg(Flags::ACK, 300, 0, 201));
        assert_eq!(t.state, TcpState::Established);
        assert!(t.actions.send_challenge_ack);
    }

    #[test]
    fn established_duplicate_ack_is_ignored() {
        let c = conn(TcpState::Established);
        // At SND.UNA: duplicate.
        let t = arrive(&c, &seg(Flags::ACK, 300, 0, 100));
        assert_eq!(t.state, TcpState::Established);
        assert!(!t.actions.apply_ack);
        // Below SND.UNA: also duplicate.
        let t = arrive(&c, &seg(Flags::ACK, 300, 0, 99));
        assert!(!t.actions.apply_ack);
    }

    #[test]
    fn established_current_ack_applies() {
        let c = conn(TcpState::Established);
        let t = arrive(&c, &seg(Flags::ACK, 300, 0, 150));
        assert_eq!(t.state, TcpState::Established);
        assert!(t.actions.apply_ack);
    }

    // ==================== close walks ====================

    #[test]
    fn established_fin_goes_close_wait() {
        let c = conn(TcpState::Established);
        let t = arrive(&c, &seg(Flags::FIN | Flags::ACK, 300, 0, 150));
        assert_eq!(t.state, TcpState::CloseWait);
        assert!(t.actions.consume_fin);
        assert!(t.actions.send_ack);
        assert!(t.actions.apply_ack);
    }

    #[test]
    fn fin_wait_1_ack_of_fin_moves_to_fin_wait_2() {
        let mut c = conn(TcpState::FinWait1);
        c.fin_sent = Some(v(150));
        // ack 151 covers the FIN at 150.
        let t = arrive(&c, &seg(Flags::ACK, 300, 0, 151));
        assert_eq!(t.state, TcpState::FinWait2);
        assert!(t.actions.apply_ack);
    }

    #[test]
    fn fin_wait_1_fin_before_ack_goes_closing() {
        let mut c = conn(TcpState::FinWait1);
        c.fin_sent = Some(v(150));
        // ack 120 does NOT cover the FIN; the peer FIN arrives too.
        let t = arrive(&c, &seg(Flags::FIN | Flags::ACK, 300, 0, 120));
        assert_eq!(t.state, TcpState::Closing);
        assert!(t.actions.consume_fin);
        assert!(t.actions.apply_ack);
    }

    #[test]
    fn fin_wait_1_ack_and_fin_in_one_segment_goes_time_wait() {
        // The simultaneous-close-with-acked-FIN case: the ACK step
        // moves to FIN-WAIT-2, the FIN step then arms TIME-WAIT.
        let mut c = conn(TcpState::FinWait1);
        c.fin_sent = Some(v(150));
        let t = arrive(&c, &seg(Flags::FIN | Flags::ACK, 300, 0, 151));
        assert_eq!(t.state, TcpState::TimeWait);
        assert!(t.actions.start_time_wait);
        assert!(t.actions.consume_fin);
    }

    #[test]
    fn fin_wait_2_fin_goes_time_wait() {
        let c = conn(TcpState::FinWait2);
        let t = arrive(&c, &seg(Flags::FIN | Flags::ACK, 300, 0, 150));
        assert_eq!(t.state, TcpState::TimeWait);
        assert!(t.actions.start_time_wait);
        assert!(t.actions.consume_fin);
        assert!(t.actions.send_ack);
    }

    #[test]
    fn close_wait_fin_reacknowledges_and_remains() {
        let c = conn(TcpState::CloseWait);
        let t = arrive(&c, &seg(Flags::FIN | Flags::ACK, 300, 0, 150));
        assert_eq!(t.state, TcpState::CloseWait);
        assert!(t.actions.consume_fin);
        assert!(t.actions.send_ack);
    }

    #[test]
    fn closing_ack_of_fin_goes_time_wait() {
        let mut c = conn(TcpState::Closing);
        c.fin_sent = Some(v(150));
        let t = arrive(&c, &seg(Flags::ACK, 300, 0, 151));
        assert_eq!(t.state, TcpState::TimeWait);
        assert!(t.actions.start_time_wait);
    }

    #[test]
    fn closing_fin_retransmit_remains_closing() {
        let mut c = conn(TcpState::Closing);
        c.fin_sent = Some(v(150));
        // Duplicate ack: the ACK step leaves CLOSING; the FIN step
        // re-acknowledges.
        let t = arrive(&c, &seg(Flags::FIN | Flags::ACK, 300, 0, 100));
        assert_eq!(t.state, TcpState::Closing);
        assert!(t.actions.consume_fin);
        assert!(t.actions.send_ack);
    }

    #[test]
    fn closing_ack_and_fin_at_nxt_starts_time_wait_once() {
        // The ACK step moves CLOSING -> TIME-WAIT (start) when the
        // ack covers our FIN; the same segment carries a FIN flag at
        // RCV.NXT (a peer FIN at a fresh position), which the FIN
        // step re-acknowledges. The wait is armed once - no restart
        // is owed.
        let mut c = conn(TcpState::Closing);
        c.fin_sent = Some(v(150));
        let t = arrive(&c, &seg(Flags::FIN | Flags::ACK, 300, 0, 151));
        assert_eq!(t.state, TcpState::TimeWait);
        assert!(t.actions.start_time_wait);
        assert!(!t.actions.restart_time_wait);
        assert!(t.actions.consume_fin);
        assert!(t.actions.send_ack);
    }

    #[test]
    fn last_ack_fin_acked_closes() {
        let mut c = conn(TcpState::LastAck);
        c.fin_sent = Some(v(150));
        let t = arrive(&c, &seg(Flags::ACK, 300, 0, 151));
        assert_eq!(t.state, TcpState::Closed);
        assert!(t.actions.closed);
        assert!(t.actions.apply_ack);
    }

    #[test]
    fn last_ack_fin_retransmit_remains() {
        let mut c = conn(TcpState::LastAck);
        c.fin_sent = Some(v(150));
        let t = arrive(&c, &seg(Flags::FIN | Flags::ACK, 300, 0, 100));
        assert_eq!(t.state, TcpState::LastAck);
        assert!(t.actions.consume_fin);
        assert!(t.actions.send_ack);
    }

    // ==================== TIME-WAIT ====================

    #[test]
    fn time_wait_validated_rst_closes() {
        let mut c = conn(TcpState::TimeWait);
        c.rcv_fin = true;
        let t = arrive(&c, &seg(Flags::RST, 300, 0, 0));
        assert_eq!(t.state, TcpState::Closed);
        assert!(t.actions.closed);
    }

    #[test]
    fn time_wait_unvalidated_rst_drops() {
        let mut c = conn(TcpState::TimeWait);
        c.rcv_fin = true;
        // Distance 200 > window; the consumed-FIN exception needs
        // seq + 1 == rcv_nxt (299), not 500.
        let t = arrive(&c, &seg(Flags::RST, 500, 0, 0));
        assert_eq!(t.state, TcpState::TimeWait);
        assert_eq!(t.actions, Actions::default());
    }

    #[test]
    fn time_wait_rst_in_window_challenges() {
        let mut c = conn(TcpState::TimeWait);
        c.rcv_fin = true;
        // In-window but not exact, and the FIN exception needs
        // seq + 1 == rcv_nxt (299), not 350: challenge, retain.
        let t = arrive(&c, &seg(Flags::RST, 350, 0, 0));
        assert_eq!(t.state, TcpState::TimeWait);
        assert!(t.actions.send_challenge_ack);
        // The RST path never refreshes the wait.
        assert!(!t.actions.restart_time_wait);
    }

    #[test]
    fn time_wait_stray_syn_challenges() {
        let mut c = conn(TcpState::TimeWait);
        c.rcv_fin = true;
        let t = arrive(&c, &seg(Flags::SYN, 300, 0, 0));
        assert_eq!(t.state, TcpState::TimeWait);
        assert!(t.actions.send_challenge_ack);
        // A pure SYN carries no ACK flag: no timer refresh.
        assert!(!t.actions.restart_time_wait);
    }

    #[test]
    fn time_wait_syn_ack_challenges_and_restarts() {
        let mut c = conn(TcpState::TimeWait);
        c.rcv_fin = true;
        let t = arrive(&c, &seg(Flags::SYN | Flags::ACK, 300, 0, 150));
        assert_eq!(t.state, TcpState::TimeWait);
        assert!(t.actions.send_challenge_ack);
        // The ACK-flagged SYN refreshes the wait (Linux compat).
        assert!(t.actions.restart_time_wait);
    }

    #[test]
    fn time_wait_fin_retransmit_restarts() {
        let mut c = conn(TcpState::TimeWait);
        c.rcv_fin = true;
        // The FIN itself sits at rcv_nxt - 1 = 299, zero payload:
        // seq + len + 1 == rcv_nxt.
        let t = arrive(&c, &seg(Flags::FIN | Flags::ACK, 299, 0, 150));
        assert_eq!(t.state, TcpState::TimeWait);
        assert!(t.actions.send_ack);
        assert!(t.actions.restart_time_wait);
    }

    #[test]
    fn time_wait_fin_without_ack_falls_through() {
        let mut c = conn(TcpState::TimeWait);
        c.rcv_fin = true;
        // No ACK flag: the retransmit arm requires it; Table 6 then
        // finds seq 299 below the window (zero length) -> plain ACK.
        let t = arrive(&c, &seg(Flags::FIN, 299, 0, 0));
        assert_eq!(t.state, TcpState::TimeWait);
        assert!(t.actions.send_ack);
        assert!(!t.actions.restart_time_wait);
    }

    #[test]
    fn time_wait_unacceptable_elicits_ack() {
        let mut c = conn(TcpState::TimeWait);
        c.rcv_fin = true;
        let t = arrive(&c, &seg(Flags::ACK, 500, 0, 150));
        assert_eq!(t.state, TcpState::TimeWait);
        assert!(t.actions.send_ack);
        // The ACK-flagged segment refreshes the wait even outside
        // the window (Linux compat, module docs).
        assert!(t.actions.restart_time_wait);
    }

    #[test]
    fn time_wait_pure_ack_at_nxt_is_silent() {
        let mut c = conn(TcpState::TimeWait);
        c.rcv_fin = true;
        let t = arrive(&c, &seg(Flags::ACK, 300, 0, 150));
        assert_eq!(t.state, TcpState::TimeWait);
        // The pure ACK at RCV.NXT needs no response, but the ACK
        // flag still refreshes the wait.
        assert!(!t.actions.send_ack);
        assert!(t.actions.restart_time_wait);
    }

    #[test]
    fn time_wait_payload_at_nxt_elicits_ack() {
        let mut c = conn(TcpState::TimeWait);
        c.rcv_fin = true;
        // Acceptable (seq at the edge, payload inside the window) but
        // not a pure ACK: a plain ACK goes out, and the wait refreshes.
        let t = arrive(&c, &seg(Flags::ACK | Flags::PSH, 300, 10, 150));
        assert_eq!(t.state, TcpState::TimeWait);
        assert!(t.actions.send_ack);
        assert!(t.actions.restart_time_wait);
    }

    #[test]
    fn time_wait_data_without_ack_elicits_ack() {
        let mut c = conn(TcpState::TimeWait);
        c.rcv_fin = true;
        // An acceptable data segment WITHOUT the ACK flag: no timer
        // refresh, but a plain ACK still goes out (mipstack parity -
        // the refresh rule keys on the ACK flag alone).
        let t = arrive(&c, &seg(Flags::PSH, 300, 10, 0));
        assert_eq!(t.state, TcpState::TimeWait);
        assert!(t.actions.send_ack);
        assert!(!t.actions.restart_time_wait);
    }

    // ==================== pure predicates ====================

    #[test]
    fn segment_acceptable_zero_window_rules() {
        // Zero window: only a zero-length segment at the exact edge.
        assert!(segment_acceptable(v(300), 0, v(300), 0));
        assert!(!segment_acceptable(v(299), 0, v(300), 0));
        assert!(!segment_acceptable(v(300), 1, v(300), 0));
    }

    #[test]
    fn segment_acceptable_open_window_rules() {
        // Window [300, 400).
        assert!(segment_acceptable(v(300), 0, v(300), 100)); // left edge
        assert!(segment_acceptable(v(399), 0, v(300), 100)); // last inside
        assert!(!segment_acceptable(v(400), 0, v(300), 100)); // edge exclusive
        // Straddling: first sequence below, last inside.
        assert!(segment_acceptable(v(250), 60, v(300), 100));
        // Straddling whose last sequence stays below the window.
        assert!(!segment_acceptable(v(250), 40, v(300), 100));
        // Payload whose last sequence reaches into the window.
        assert!(segment_acceptable(v(350), 60, v(300), 100));
    }

    #[test]
    fn segment_acceptable_wraps_serially() {
        // Window [0xFFFF_FFF0, 0x0000_0054).
        assert!(segment_acceptable(v(0xFFFF_FFF8), 0, v(0xFFFF_FFF0), 100));
        assert!(segment_acceptable(v(0x0000_0010), 0, v(0xFFFF_FFF0), 100));
        assert!(!segment_acceptable(v(0x0000_0080), 0, v(0xFFFF_FFF0), 100));
    }

    #[test]
    fn rst_verdict_exact_edge_resets() {
        assert_eq!(rst_verdict(v(300), v(300), 100, false), RstVerdict::Reset);
        // Even with a zero window: the exact edge admits (RFC 9293
        // zero-window allowance for RSTs).
        assert_eq!(rst_verdict(v(300), v(300), 0, false), RstVerdict::Reset);
    }

    #[test]
    fn rst_verdict_consumed_fin_resets() {
        // seq + 1 == rcv_nxt with the FIN received: the peer aborted
        // right after its FIN.
        assert_eq!(rst_verdict(v(299), v(300), 100, true), RstVerdict::Reset);
        // Without the FIN received the same sequence drops (299 is
        // below the window and the exception needs the FIN).
        assert_eq!(rst_verdict(v(299), v(300), 100, false), RstVerdict::Drop);
        // One past the FIN sequence is not the exception; with a zero
        // window it falls outside.
        assert_eq!(rst_verdict(v(301), v(300), 0, true), RstVerdict::Drop);
    }

    #[test]
    fn rst_verdict_in_window_challenges() {
        // Inside the window but not exact: challenge and retain.
        assert_eq!(
            rst_verdict(v(350), v(300), 100, false),
            RstVerdict::Challenge
        );
        // The last in-window sequence still challenges.
        assert_eq!(
            rst_verdict(v(399), v(300), 100, false),
            RstVerdict::Challenge
        );
        // The window edge is exclusive: outside drops silently.
        assert_eq!(rst_verdict(v(400), v(300), 100, false), RstVerdict::Drop);
        // Below the left edge drops silently.
        assert_eq!(rst_verdict(v(299), v(300), 100, false), RstVerdict::Drop);
    }

    #[test]
    fn rst_verdict_wraps_serially() {
        // rcv_nxt near the wrap: the exact edge resets across zero.
        assert_eq!(
            rst_verdict(v(0xFFFF_FFF0), v(0xFFFF_FFF0), 50, false),
            RstVerdict::Reset
        );
        // Distance 32 < 50: in-window challenge across the wrap.
        assert_eq!(
            rst_verdict(v(0x0000_0010), v(0xFFFF_FFF0), 50, false),
            RstVerdict::Challenge
        );
        // Distance 144 >= 50: outside drops.
        assert_eq!(
            rst_verdict(v(0x0000_0080), v(0xFFFF_FFF0), 50, false),
            RstVerdict::Drop
        );
        // Below the left edge: 0xFFFF_FFE0 precedes 0xFFFF_FFF0.
        assert_eq!(
            rst_verdict(v(0xFFFF_FFE0), v(0xFFFF_FFF0), 50, false),
            RstVerdict::Drop
        );
    }

    #[test]
    fn stamp_acceptable_tracks_the_acked_edge() {
        // At or below rcv_acked: admitted; above: not.
        assert!(stamp_acceptable(v(100), v(100)));
        assert!(stamp_acceptable(v(99), v(100)));
        assert!(!stamp_acceptable(v(101), v(100)));
        // Serial wrap: 0xFFFF_FFF0 precedes 100, so it is admitted.
        assert!(stamp_acceptable(v(0xFFFF_FFF0), v(100)));
        // 101 follows 0xFFFF_FFF0 serially: not admitted.
        assert!(!stamp_acceptable(v(101), v(0xFFFF_FFF0)));
    }
}
