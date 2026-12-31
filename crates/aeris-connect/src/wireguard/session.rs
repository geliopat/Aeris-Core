//! Long-lived WireGuard/AmneziaWG session layer (parity A8.2).
//!
//! The one-shot [`super::WireGuardNodeSpec::handshake`] path proves the
//! wire format against the owner's stand; this module completes the
//! reference client model: a peer session that owns the **reference timer
//! state machine** (amneziawg-go `device/timers.go` @ `1015ffbe`) on top
//! of the boringtun protocol object.
//!
//! # Strategy (approved design, 26.12)
//!
//! - The session layer owns the timer model (five reference timers +
//!   their hooks + timeout functions); boringtun's internal
//!   `Tunn::update_timers` is **never** called — its rekey/keepalive
//!   policy would fight the reference semantics.
//! - `Tunn` stays the protocol engine: encapsulation (with a
//!   caller-drawn in-AEAD pad), decapsulation, handshake formatting.
//!   The fork patches are minimal and provenance-tagged (pad parameter,
//!   nonce getter, queue accessors, `DisableCookies` wiring).
//! - The adaptive per-peer `udpWindow` (peer.go:60/84) lives here:
//!   grown on every transport packet (TX send.go:602-605, RX
//!   receive.go:518-521), reset on endpoint change
//!   ([`WireGuardSession::reset_udp_window`], reference
//!   `SetEndpointFromPacket` peer.go:284-295).
//!
//! # Documented divergences from the reference (A8.2 scope)
//!
//! 1. **Batching**: the reference pipelines through goroutine queues
//!    (staged → encryption → sequential sender/receiver) and applies
//!    hooks per *batch*; this layer applies them per *datagram* (one
//!    `send`/`recv` = one element). Timer state after any sequence is
//!    identical; only intermediate batching differs.
//! 2. **16-alignment fallback** (`calculatePaddingSize`, send.go:631)
//!    is not implemented: the padding chain stops at
//!    contentPaddingAddition → randomTrailer. boringtun-TODO, P2
//!    candidate; not listed in PARITY line 35.
//! 3. **contentPaddingAddition / relay** (AWG 3.x) — out of scope
//!    (not in PARITY line 35).
//! 4. **Post-response keepalive**: the fork's built-in convenience
//!    keepalive (formatted inside `decapsulate` before any policy layer
//!    can run) is DISCARDED; the session sends its own keepalive with
//!    reference `SendKeepalive` semantics (staged-aware, padded). The
//!    fork keeps the built-in for API compatibility (one-shot
//!    `handshake()` path, fork tests).
//! 5. **Rekey during an in-progress handshake**: the reference sends a
//!    fresh initiation unconditionally (its only rate limit is
//!    `rekeyMinTimeout`); boringtun's in-progress guard would suppress
//!    it, so every initiation here uses `force_resend=true`.
//! 6. **`ReceivedWithKeypair` handshake-complete on data RX**
//!    (receive.go:511-515 — first data packet confirms the keypair and
//!    flushes staged packets): not observable through boringtun's
//!    public API; the session completes the handshake on the response
//!    packet only.
//! 7. **TX/RX byte counters** (`peer.txBytes`/`rxBytes`) — device
//!    statistics without a connect-layer consumer; not tracked.
//! 8. **Hooks on MAC-invalid handshake RX**: the reference validates
//!    MAC1/MAC2 *before* the traversal/received hooks (receive.go:365,
//!    419-420); boringtun validates inside `decapsulate` (after the
//!    hooks ran here). Effect: hooks fire on a MAC-invalid response
//!    that the reference would skip — harmless timer churn, the packet
//!    is dropped either way.
//! 9. **Server role** (answering initiations, cookie challenges,
//!    `SendHandshakeResponse`) — the reference client device shares
//!    that code path, but the Aeris connect layer is initiator-only;
//!    inbound initiations/cookie replies are dropped.
//! 10. **v1.5 junk-selection state placement** (A8.5): the reference
//!     `SpecialHandshakeHandler` lives on the device (shared across
//!     peers); the Aeris session is single-peer, so the state
//!     (`isFirstDone`/`nextItime` equivalents) lives on the session —
//!     identical observable behaviour for the single-peer shape. The
//!     interval is measured against the session clock (the injectable
//!     timer base used by every other deadline here), not a raw
//!     `time.Now()` read.
//!
//! Key material stays secret: it lives inside `Tunn`/`Obfuscator` and
//! is never logged or surfaced (field paths only).

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use aeris_wireguard::obf::TYPE_TRANSPORT;
use aeris_wireguard::{AmneziaWGParams, Obfuscator};
use boringtun::noise::{Packet, Tunn, TunnResult};
use rand::Rng as _;

use super::transport::{SocketTransport, WgTransport};
use super::{WireGuardConnectError, WireGuardNodeSpec};

/// Reference `RekeyAfterMessages` (constants.go:15) — the send-nonce
/// rekey bound (`keepKeyFreshSending`, send.go:297).
const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
/// Reference `RejectAfterMessages` (constants.go:16) — the staged-send
/// hard bound (`SendStagedPackets`, send.go:443/456):
/// `(1 << 64) - (1 << 13) - 1` evaluated in u64 arithmetic.
const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13) - 1;
/// Reference `MaxTimerHandshakes` (constants.go:19: `90 / 5` —
/// RekeyAttemptTime / RekeyTimeout).
const MAX_TIMER_HANDSHAKES: u32 = 18;
/// Reference `RekeyTimeoutJitterMaxMs` (constants.go:20):
/// `fastrandn(334)` ∈ [0, 333] ms.
const REKEY_TIMEOUT_JITTER_MAX_MS: u64 = 334;
/// Reference `DefaultUdpWindow` (constants.go:27) — the initial
/// per-peer trailer window.
const DEFAULT_UDP_WINDOW: usize = 500;
/// Reference `MinMessageSize` (constants.go:31 = MessageTransportSize
/// = MessageTransportHeaderSize 16 + poly1305.TagSize 16).
const MIN_MESSAGE_SIZE: usize = 32;
/// Staged-queue bound: boringtun's `MAX_QUEUE_DEPTH` (256). The
/// reference `StagePackets` drops the OLDEST container on overflow
/// (send.go:424-430); mirrored.
const MAX_STAGED_PACKETS: usize = 256;
/// Reference defaults (constants.go:14-25).
const DEF_REKEY_AFTER_SECS: u32 = 120;
const DEF_REKEY_TIMEOUT_SECS: u32 = 5;
const DEF_REJECT_AFTER_SECS: u32 = 180;
const DEF_KEEPALIVE_TIMEOUT_SECS: u32 = 10;
/// TX scratch buffer: MTU-class content (1500) + trailer window slack.
/// `encapsulate_with_padding` requires `dst.len() >= src.len() + 32`
/// (fork panic guard); the pad clamp below keeps the wire inside.
const TX_BUFFER_SIZE: usize = 4096;
/// RX datagram buffer: transport wire <= window + S4 slack; handshake
/// trailers fill up to the (grown) window. 2048 covers S4 up to ~500.
const RX_BUFFER_SIZE: usize = 2048;
/// Decapsulation scratch: cookie reply (64) / keepalive (32) / tunnel
/// packet (<= MTU class).
const DEC_BUFFER_SIZE: usize = 2048;

/// One reference timer slot (timers.go:19-74): a pending duration with
/// its deadline on the session clock. `None` = `IsPending() == false`
/// (the reference `duration == 0`).
#[derive(Debug, Clone, Copy)]
struct Timer {
    deadline: Option<Instant>,
}

impl Timer {
    fn new() -> Self {
        Self { deadline: None }
    }

    /// Reference `Mod` (timers.go:49-54).
    fn mod_at(&mut self, now: Instant, d: Duration) {
        self.deadline = Some(now + d);
    }

    /// Reference `Del` (timers.go:56-61).
    fn del(&mut self) {
        self.deadline = None;
    }

    /// Reference `IsPending` (timers.go:70-74).
    fn is_pending(&self) -> bool {
        self.deadline.is_some()
    }

    fn expired_at(&self, now: Instant) -> bool {
        self.deadline.is_some_and(|d| now >= d)
    }
}

/// The reference per-peer timer state (timers.go:180-218: fields armed
/// by `timersStart`).
#[derive(Debug)]
struct PeerTimers {
    retransmit_handshake: Timer,
    send_keepalive: Timer,
    new_handshake: Timer,
    zero_key_material: Timer,
    persistent_keepalive: Timer,
    handshake_attempts: u32,
    max_handshake_attempts: u32,
    sent_last_minute_handshake: bool,
    need_another_keepalive: bool,
}

/// One staged outbound packet (reference queue element, send.go:88-104:
/// `isKeepalive` flag + content).
#[derive(Debug)]
struct StagedPacket {
    content: Vec<u8>,
    is_keepalive: bool,
}

/// Long-lived WireGuard/AmneziaWG client session.
///
/// Driven by the caller (runtime layer, A8.2 part 2 — TBD): alternate
/// [`WireGuardSession::service`] (timer expirations against the session
/// clock), [`WireGuardSession::send`] (TUN-read packets) and
/// [`WireGuardSession::recv`] (network datagrams). The session never
/// spawns tasks and never blocks beyond one `recv` (socket read-timeout
/// policy belongs to the caller; `WouldBlock`/`TimedOut` map to `None`).
pub struct WireGuardSession {
    amnezia: AmneziaWGParams,
    /// Mihomo shape: `Option<u16>` — an unambiguous interval (the
    /// design decision of 26.12: `PickOne` semantics of the reference
    /// `UintRange` is trivially preserved; the range form arrives with
    /// A8.5 amneziawg-tools parity if the owner wants it).
    keepalive_interval: Option<u16>,
    obf: Obfuscator,
    tunn: Tunn,
    /// Датаграммный транспорт (шов 12-17-ii-b): сокет (прод-дефолт)
    /// или синхронный мост поверх UDP-сессии несущего прокси.
    /// `Send` — сессия переезжает в спавненный поток-драйвер
    /// (`wg_leg`/`tun_wg`).
    transport: Box<dyn WgTransport + Send>,
    timers: PeerTimers,
    /// Session clock: every timer deadline and keypair age is measured
    /// against it. `service(now)` advances it monotonically — the
    /// production driver passes `Instant::now()`, tests pass synthetic
    /// instants (deterministic timer semantics without sleeping).
    clock: Instant,
    /// Adaptive per-peer trailer window (peer.go:60/84).
    udp_window: usize,
    /// When the current keypair was derived (response RX). `None` until
    /// the first handshake completes; ages the rekey/zero decisions
    /// (`keypair.created`, send.go:297, send.go:443).
    keypair_created: Option<Instant>,
    /// Last initiation send time — the `rekeyMinTimeout` throttle
    /// (send.go:112-127).
    last_sent_handshake: Option<Instant>,
    /// A8.5 (v1.5 junk selection): whether the special chains (I1-I5)
    /// fired at least once (reference `isFirstDone`,
    /// `special_handshake_handler.go`:49-53) and when they may fire
    /// next (reference `nextItime = now + ITimeout`, line 56). The
    /// reference keeps the handler state on the DEVICE (shared across
    /// peers); the single-peer session shape makes the per-session
    /// state equivalent (divergence 10).
    special_junk_fired: bool,
    next_special_junk: Option<Instant>,
    /// Whether a boringtun session exists (response RX → true;
    /// `zero_and_flush` → false). Mirrors `keypair.Current() != nil`.
    established: bool,
    /// Staged packets awaiting a keypair (reference `queue.staged`).
    staged: VecDeque<StagedPacket>,
    tx_buf: Vec<u8>,
    /// First transport-send error observed by `service` (the reference
    /// logs and continues; this layer surfaces it honestly — no hidden
    /// errors, AGENTS §3.3).
    last_error: Option<WireGuardConnectError>,
}

impl WireGuardSession {
    /// Resolve the node endpoint, bind a UDP socket and build the
    /// session (DNS like the one-shot `handshake()` path: first
    /// candidate wins).
    pub async fn connect(
        spec: &WireGuardNodeSpec,
        node_resolver: Option<&crate::NodeResolver>,
    ) -> Result<Self, WireGuardConnectError> {
        let addrs = super::resolve_endpoint(
            &spec.config.server,
            spec.config.port,
            spec.dial.ip_version,
            spec.remote_dns_resolve,
            &spec.dns,
            node_resolver,
        )
        .await?;
        // 12-43c N2 (документированный разрыв): WG-поверхность СЕРИЙНА
        // — цикл выбирает ЛОКАЛЬНЫЙ bind-сокет (первый удачный), а не
        // гонит диалы; `tcp-concurrent` — TCP-диал-сайты.
        let mut last_err: Option<WireGuardConnectError> = None;
        let mut bound = None;
        for candidate in addrs {
            match UdpSocket::bind("0.0.0.0:0") {
                Ok(socket) => {
                    bound = Some((socket, candidate));
                    break;
                }
                Err(err) => last_err = Some(WireGuardConnectError::Io(err.kind())),
            }
        }
        let (socket, peer_addr) = match bound {
            Some(pair) => pair,
            None => {
                return Err(last_err
                    .unwrap_or(WireGuardConnectError::Resolve(std::io::ErrorKind::NotFound)));
            }
        };
        Self::with_socket(spec, socket, peer_addr)
    }

    /// Build a session over a caller-supplied socket and endpoint
    /// (loopback tests; the runtime driver may reuse a bound socket).
    pub fn with_socket(
        spec: &WireGuardNodeSpec,
        socket: UdpSocket,
        peer_addr: SocketAddr,
    ) -> Result<Self, WireGuardConnectError> {
        Self::with_transport(spec, Box::new(SocketTransport::new(socket, peer_addr)))
    }

    /// Build a session over the datagram transport seam (срез
    /// 12-17-ii-b): носитель — вызывающая сторона (прод: сокет;
    /// каскад `dialer-proxy`: синхронный мост поверх UDP-сессии
    /// несущего прокси — `aeris-core`).
    pub fn with_transport(
        spec: &WireGuardNodeSpec,
        transport: Box<dyn WgTransport + Send>,
    ) -> Result<Self, WireGuardConnectError> {
        let tunn = spec.config.build_tunn(0);
        // DisableCookies wiring (A8.2): reference device.disableCookies
        // (device.go:131) skips the RX underload defense outright
        // (receive.go:372-387); MAC1 stays verified. The one-shot
        // `handshake()` path wires the same flag (mod.rs). The setter
        // takes &self (the rate limiter holds interior mutability).
        tunn.set_cookies_disabled(spec.amnezia.disable_cookies);
        let obf = Obfuscator::new(spec.amnezia.clone(), spec.amnezia.header_protection_key);
        let mut session = Self {
            amnezia: spec.amnezia.clone(),
            keepalive_interval: spec.config.persistent_keepalive,
            obf,
            tunn,
            transport,
            timers: PeerTimers {
                retransmit_handshake: Timer::new(),
                send_keepalive: Timer::new(),
                new_handshake: Timer::new(),
                zero_key_material: Timer::new(),
                persistent_keepalive: Timer::new(),
                // timersStart (timers.go:213-218).
                handshake_attempts: 0,
                max_handshake_attempts: MAX_TIMER_HANDSHAKES,
                sent_last_minute_handshake: false,
                need_another_keepalive: false,
            },
            clock: Instant::now(),
            udp_window: DEFAULT_UDP_WINDOW,
            keypair_created: None,
            last_sent_handshake: None,
            special_junk_fired: false,
            next_special_junk: None,
            established: false,
            staged: VecDeque::new(),
            tx_buf: vec![0u8; TX_BUFFER_SIZE],
            last_error: None,
        };
        // timersStart: the attempt budget draws from the configured
        // range once (amnezia is moved in above; recompute here).
        session.timers.max_handshake_attempts = session.max_handshake_attempts();
        Ok(session)
    }

    /// Whether a session keypair exists (response RX done).
    pub fn established(&self) -> bool {
        self.established
    }

    /// The current adaptive trailer window (diagnostics/tests).
    pub fn udp_window(&self) -> usize {
        self.udp_window
    }

    /// Reset the trailer window to [`DEFAULT_UDP_WINDOW`] — reference
    /// endpoint-change reset (`SetEndpointFromPacket`, peer.go:284-295:
    /// the window only survives while the endpoint is stable). The
    /// runtime driver calls this when it re-points the peer endpoint.
    pub fn reset_udp_window(&mut self) {
        self.udp_window = DEFAULT_UDP_WINDOW;
    }

    /// IP текущего эндпоинта (源-адрес деинкапсуляции — консумпция
    /// ПОДАТУФЕКТНО; 12-47A P7-A3: драйвер сравнивает с новым
    /// адресом пере-резолва).
    #[must_use]
    pub fn peer_ip(&self) -> IpAddr {
        self.transport.peer_ip()
    }

    /// Смена эндпоинта (12-47A P7-A3 — паритет mihomo
    /// `updateServerAddr` @ `wireguard.go:609-626`): транспорт
    /// ре-адресует датаграммное назначение; хвостовое окно сбрасывается
    /// (референс endpoint-change reset — `SetEndpointFromPacket`
    /// peer.go:284-295; семантика [`Self::reset_udp_window`]).
    pub fn set_endpoint(&mut self, addr: SocketAddr) -> io::Result<()> {
        self.transport.set_endpoint(addr)?;
        self.reset_udp_window();
        Ok(())
    }

    /// First transport error observed inside `service`, if any (the
    /// reference logs and continues; see divergence 7/module docs).
    pub fn take_error(&mut self) -> Option<WireGuardConnectError> {
        self.last_error.take()
    }

    /// Socket read-timeout policy (A8.2 runtime driver contract): the
    /// caller owns it (module docs — `recv` maps `WouldBlock`/`TimedOut`
    /// to `None`); the runtime bridge applies its configured timeout at
    /// construction so an idle socket never blocks the event loop.
    /// `None` restores the blocking default. Failures surface typed
    /// (no hidden error paths, AGENTS §3.3).
    pub fn set_recv_timeout(
        &mut self,
        timeout: Option<Duration>,
    ) -> Result<(), WireGuardConnectError> {
        self.transport
            .set_recv_timeout(timeout)
            .map_err(|err| WireGuardConnectError::Io(err.kind()))
    }

    // ------------------------------------------------------------------
    // TX path
    // ------------------------------------------------------------------

    /// Queue one plaintext packet for transmission (reference
    /// `RoutineReadFromTUN` → `StagePackets` → `SendStagedPackets`,
    /// send.go:384-387/417-446). Overflow drops the oldest staged
    /// packet (reference default branch, send.go:424-430).
    pub fn send(&mut self, plain: &[u8]) -> Result<(), WireGuardConnectError> {
        if self.staged.len() >= MAX_STAGED_PACKETS {
            self.staged.pop_front();
        }
        self.staged.push_back(StagedPacket {
            content: plain.to_vec(),
            is_keepalive: false,
        });
        self.send_staged()
    }

    /// Reference `SendStagedPackets` (send.go:436-446): without a live
    /// keypair (or with an exhausted nonce / expired keychain age) the
    /// staged packets stay and a fresh initiation is requested; with a
    /// live keypair every staged packet is encrypted and sent.
    fn send_staged(&mut self) -> Result<(), WireGuardConnectError> {
        let stale = !self.established
            || self.tunn.current_send_nonce() >= REJECT_AFTER_MESSAGES
            || self.keypair_age() >= self.keychain_expire_time();
        if stale {
            return self.send_handshake_initiation(false);
        }
        while let Some(pkt) = self.staged.pop_front() {
            self.transmit(&pkt.content, pkt.is_keepalive)?;
        }
        Ok(())
    }

    /// Reference `SendKeepalive` (send.go:86-104): queue a keepalive
    /// only when nothing is staged, then ALWAYS flush the staged queue
    /// (the `SendStagedPackets` call sits outside the `if`).
    fn send_keepalive(&mut self) -> Result<(), WireGuardConnectError> {
        if self.staged.is_empty() {
            self.staged.push_back(StagedPacket {
                content: Vec::new(),
                is_keepalive: true,
            });
        }
        self.send_staged()
    }

    /// Reference `RoutineEncryption` (send.go:587-659) +
    /// `RoutineSequentialSender` (send.go:664-734) for one packet.
    fn transmit(
        &mut self,
        content: &[u8],
        is_keepalive: bool,
    ) -> Result<(), WireGuardConnectError> {
        let s4 = usize::try_from(self.amnezia.s4).unwrap_or(usize::MAX);
        // Window update (send.go:602-605): max(w, S4 + MinMessageSize
        // + content_len) — measured BEFORE the trailer pad is drawn.
        let packet_size = s4 + MIN_MESSAGE_SIZE + content.len();
        if self.udp_window < packet_size {
            self.udp_window = packet_size;
        }
        // Padding chain (send.go:622-638): contentPaddingAddition is
        // AWG 3.x (divergence 3); randomTrailer here; the 16-alignment
        // fallback is divergence 2.
        let mut pad = self.transport_pad(packet_size);
        // Clamp to the scratch buffer (the fork clamps again internally;
        // this bound is stricter and keeps the wire inside TX_BUFFER).
        let room = TX_BUFFER_SIZE.saturating_sub(packet_size);
        if pad > room {
            pad = room;
        }
        if content.len() + MIN_MESSAGE_SIZE + s4 > TX_BUFFER_SIZE {
            return Err(WireGuardConnectError::PacketTooLarge(content.len()));
        }
        // Seal with the in-AEAD zero pad (fork `format_packet_data`).
        // `to_vec` frees the scratch borrow before the hook calls take
        // `&mut self` (the reference uses pooled buffers — divergence 1
        // covers the allocation shape).
        let wire = match self
            .tunn
            .encapsulate_with_padding(content, &mut self.tx_buf, pad)
        {
            TunnResult::WriteToNetwork(w) => w.to_vec(),
            TunnResult::Err(err) => {
                return Err(WireGuardConnectError::Noise(format!("{err:?}")));
            }
            _ => {
                // established=true guarantees a session slot; defensive
                // staging keeps the reference "packets survive until a
                // keypair exists" invariant.
                self.staged.push_back(StagedPacket {
                    content: content.to_vec(),
                    is_keepalive,
                });
                return self.send_handshake_initiation(false);
            }
        };
        // Obfuscation: junk buffers first, then the message (reference
        // batch order send.go:139-181; the obf layer injects the junk).
        // Adaptive window (A8.2): handshake-class trailers fill up to
        // it; transport trailers already rode inside the AEAD.
        let batch = self
            .obf
            .obfuscate_out_with_window(&wire, self.udp_window)
            .map_err(WireGuardConnectError::Wire)?;
        // Hooks BEFORE the wire goes out (send.go:708-709).
        self.timers_any_authenticated_packet_traversal();
        self.timers_any_authenticated_packet_sent();
        // SendBuffers (send.go:711); txBytes accounting is divergence 7.
        let send_result = self.send_batch(&batch);
        if !is_keepalive {
            // send.go:712-714 — runs even when the send failed.
            self.timers_data_sent();
        }
        send_result?;
        // send.go:733 — only on a successful send (the reference
        // `continue`s past it on error, send.go:728-731).
        self.keep_key_fresh_sending();
        Ok(())
    }

    /// Reference `SendHandshakeInitiation` (send.go:106-189).
    fn send_handshake_initiation(&mut self, is_retry: bool) -> Result<(), WireGuardConnectError> {
        // send.go:107-110: a fresh (non-retry) initiation resets the
        // attempt budget.
        if !is_retry {
            self.timers.handshake_attempts = 0;
            self.timers.max_handshake_attempts = self.max_handshake_attempts();
        }
        // Throttle (send.go:112-127): `rekeyMinTimeout` since the last
        // initiation - the reference's ONLY initiation rate limit.
        let throttle = self.rekey_min_timeout();
        let throttled = self
            .last_sent_handshake
            .is_some_and(|last| self.clock.saturating_duration_since(last) < throttle);
        if throttled {
            return Ok(());
        }
        self.last_sent_handshake = Some(self.clock);
        // force=true (divergence 5): the reference creates a fresh
        // initiation unconditionally; boringtun's in-progress guard
        // would otherwise suppress retransmissions and rekeys.
        let wire = match self
            .tunn
            .format_handshake_initiation(&mut self.tx_buf, true)
        {
            TunnResult::WriteToNetwork(w) => w.to_vec(),
            // Unreachable with force=true; keep the reference's
            // silent-skip shape anyway.
            _ => return Ok(()),
        };
        // A8.5 (v1.5 junk selection): the reference draws the chain
        // decoys INSIDE the send, after the throttle and the initiation
        // format (send.go:130-150); the selection state is the session's
        // ([`Self::draw_special_junk`]).
        let special_junk = self.draw_special_junk();
        let batch = self
            .obf
            .obfuscate_initiation_batch(&wire, self.udp_window, special_junk)
            .map_err(WireGuardConnectError::Wire)?;
        // Hooks BEFORE the wire goes out (send.go:164-165).
        self.timers_any_authenticated_packet_traversal();
        self.timers_any_authenticated_packet_sent();
        self.send_batch(&batch)?;
        // send.go:186.
        self.timers_handshake_initiated();
        Ok(())
    }

    /// A8.5 (v1.5): the junk selection for ONE initiation — reference
    /// `SpecialHandshakeHandler.GenerateSpecialJunk`
    /// (`special_handshake_handler.go`:43-63):
    ///
    /// - special chains (I1-I5) not defined → `false` WITHOUT touching
    ///   the state (the reference early-returns nil, lines 44-46 —
    ///   `IsDefined()` is `len(generators) > 0`,
    ///   `tag_junk_packet_generators.go`:20-22);
    /// - the first initiation always fires (reference `isFirstDone`,
    ///   lines 49-53);
    /// - later initiations fire only when `now > nextItime` (the
    ///   reference `isTimeToSendSpecial` is a strict `After`, line 62);
    /// - every fire arms `nextItime = now + ITimeout` (line 56);
    ///   `ITimeout` unset/0 → `nextItime = now` → the NEXT initiation
    ///   (a strictly later clock) fires again: special junk on every
    ///   initiation — the reference default shape (`uapi.go`:442 only
    ///   multiplies the parsed value by a second).
    ///
    /// `false` makes the caller draw the controlled chains (J1-J3)
    /// instead (reference send.go:136-143 — `GenerateControlledJunk`
    /// has NO throttle of its own). The interval is measured against
    /// the session clock (divergence 10).
    fn draw_special_junk(&mut self) -> bool {
        if self.amnezia.chains.is_empty() {
            return false;
        }
        if !self.special_junk_fired {
            self.special_junk_fired = true;
        } else if self
            .next_special_junk
            .is_some_and(|next| self.clock <= next)
        {
            // Suppressed by itime: the controlled junk rides instead.
            return false;
        }
        let itime_secs = self.amnezia.itime.unwrap_or(0);
        self.next_special_junk = Some(self.clock + Duration::from_secs(itime_secs));
        true
    }

    /// Write every buffer of one outbound batch to the peer socket.
    fn send_batch(&mut self, batch: &[Vec<u8>]) -> Result<(), WireGuardConnectError> {
        for pkt in batch {
            self.transport
                .send_datagram(pkt)
                .map_err(|err| WireGuardConnectError::Io(err.kind()))?;
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // RX path
    // ------------------------------------------------------------------

    /// Receive and process ONE network datagram.
    ///
    /// `Ok(Some(packet))` — a decrypted tunnel packet; `Ok(None)` —
    /// nothing actionable (junk, keepalive, dropped shape, or no data
    /// within the socket's read timeout). Timer hooks follow the
    /// reference batch semantics for a single element (divergence 1).
    pub fn recv(&mut self) -> Result<Option<Vec<u8>>, WireGuardConnectError> {
        let mut raw = [0u8; RX_BUFFER_SIZE];
        let n = match self.transport.recv_datagram(&mut raw) {
            Ok(Some(n)) => n,
            // «Сейчас пусто»: таймаут сокета/пустая очередь моста —
            // политика дедлайна вызывающей стороны (контракт сессии).
            Ok(None) => return Ok(None),
            Err(err) => return Err(WireGuardConnectError::Io(err.kind())),
        };
        let mut owned = raw[..n].to_vec();
        let Some(msg) = self.obf.deobfuscate_in(&mut owned) else {
            // Junk / unmatched shape: dropped silently (reference).
            return Ok(None);
        };
        // Classify BEFORE decapsulation: the response path has
        // reference hook ordering of its own (receive.go:430-475).
        match Tunn::parse_incoming_packet(&msg) {
            Ok(Packet::HandshakeResponse(_)) => self.on_response(&msg),
            Ok(Packet::PacketData(_)) => self.on_data(&msg),
            // Divergence 9: initiator-only session.
            Ok(Packet::HandshakeInit(_)) | Ok(Packet::PacketCookieReply(_)) => Ok(None),
            Err(_) => Ok(None),
        }
    }

    /// Handshake response RX (reference receive.go:430-475, order):
    /// traversal + received hooks → session derivation (inside
    /// `decapsulate`) → sessionDerived + handshakeComplete →
    /// SendKeepalive (which flushes the staged queue).
    fn on_response(&mut self, msg: &[u8]) -> Result<Option<Vec<u8>>, WireGuardConnectError> {
        // receive.go:461-462 (divergence 8 covers the MAC-invalid edge).
        self.timers_any_authenticated_packet_traversal();
        self.timers_any_authenticated_packet_received();
        let mut dec = [0u8; DEC_BUFFER_SIZE];
        match self
            .tunn
            .decapsulate(Some(self.transport.peer_ip()), msg, &mut dec)
        {
            TunnResult::WriteToNetwork(w) => {
                // Two WriteToNetwork shapes can answer a response:
                // a) the fork's built-in convenience keepalive (DATA
                //    type, pad 0) — divergence 4: discarded, the
                //    session sends its own keepalive below;
                // b) a cookie reply (underload + MAC2 mismatch, the
                //    rate limiter generated it inside `decapsulate`) —
                //    the reference sends such a reply out
                //    (SendHandshakeCookie analog); the handshake does
                //    NOT complete.
                let typ = if w.len() >= 4 {
                    u32::from_le_bytes([w[0], w[1], w[2], w[3]])
                } else {
                    0
                };
                if typ != TYPE_TRANSPORT {
                    return self.send_batch(&[w.to_vec()]).map(|()| None);
                }
                self.established = true;
                self.keypair_created = Some(self.clock);
                // receive.go:473-474.
                self.timers_session_derived();
                self.timers_handshake_complete();
                // receive.go:475 — SendKeepalive flushes staged packets
                // (send.go:103 sits outside the staged-empty `if`).
                self.send_keepalive()?;
                Ok(None)
            }
            TunnResult::Done => Ok(None),
            // Invalid MAC / decode failure: dropped silently
            // (receive.go:447-450/468-471).
            _ => Ok(None),
        }
    }

    /// Transport data RX (reference receive.go:500-583, single-element
    /// batch): replay validation inside `decapsulate` → window update →
    /// keepalive check → batch-end hooks → data-received hook.
    fn on_data(&mut self, msg: &[u8]) -> Result<Option<Vec<u8>>, WireGuardConnectError> {
        let mut dec = [0u8; DEC_BUFFER_SIZE];
        match self
            .tunn
            .decapsulate(Some(self.transport.peer_ip()), msg, &mut dec)
        {
            // The two IP-family variants carry different source types
            // (no or-pattern unification); the hook sequence is
            // identical (reference: one element = one batch slot).
            TunnResult::WriteToTunnelV4(plain, _src) => self.data_packet_received(msg.len(), plain),
            TunnResult::WriteToTunnelV6(plain, _src) => self.data_packet_received(msg.len(), plain),
            TunnResult::Done => {
                // Keepalive (receive.go:523: empty content or a first
                // zero byte — RandomTrailers pads keepalives inside the
                // AEAD): window + batch hooks, but NO data-received
                // hook (dataPacketReceived stays false).
                self.update_rx_window(msg.len());
                self.keep_key_fresh_receiving();
                self.timers_any_authenticated_packet_traversal();
                self.timers_any_authenticated_packet_received();
                Ok(None)
            }
            // Replay rejection / decode failure: dropped silently
            // (receive.go:506-508, boringtun's typed error channel).
            _ => Ok(None),
        }
    }

    /// Shared data-packet RX tail (both IP families): window update +
    /// batch-end hooks + data-received hook (receive.go:518-521,
    /// 575-583).
    fn data_packet_received(
        &mut self,
        msg_len: usize,
        plain: &[u8],
    ) -> Result<Option<Vec<u8>>, WireGuardConnectError> {
        self.update_rx_window(msg_len);
        // receive.go:575-580 (batch-end hooks) + 581-583.
        self.keep_key_fresh_receiving();
        self.timers_any_authenticated_packet_traversal();
        self.timers_any_authenticated_packet_received();
        self.timers_data_received();
        Ok(Some(plain.to_vec()))
    }

    /// RX window update (receive.go:518-521):
    /// `max(w, S4 + 16 + content_len)` where `content_len` is the
    /// decrypted content INCLUDING the in-AEAD trailer zeros. boringtun
    /// trims to the IP length before returning, so the content length
    /// is recomputed from the deobfuscated message: msg = 16 header +
    /// content + 16 tag → content = msg − 32 → candidate = S4 + msg − 16.
    fn update_rx_window(&mut self, msg_len: usize) {
        let s4 = usize::try_from(self.amnezia.s4).unwrap_or(0);
        let content = msg_len.saturating_sub(MIN_MESSAGE_SIZE);
        let candidate = s4 + 16 + content;
        if self.udp_window < candidate {
            self.udp_window = candidate;
        }
    }

    // ------------------------------------------------------------------
    // Timer hooks (timers.go) and timeout functions
    // ------------------------------------------------------------------

    /// timers.go:198-203 — re-arm the persistent keepalive on every
    /// authenticated traversal (TX or RX).
    fn timers_any_authenticated_packet_traversal(&mut self) {
        let interval = self.keepalive_interval.unwrap_or(0);
        if interval != 0 {
            // Single-value interval: PickOne is the value itself.
            let d = Duration::from_secs(u64::from(interval));
            self.timers.persistent_keepalive.mod_at(self.clock, d);
        }
    }

    /// timers.go:159-163 — any authenticated packet sent cancels the
    /// send-keepalive timer.
    fn timers_any_authenticated_packet_sent(&mut self) {
        self.timers.send_keepalive.del();
    }

    /// timers.go:166-170 — any authenticated packet received cancels
    /// the new-handshake timer.
    fn timers_any_authenticated_packet_received(&mut self) {
        self.timers.new_handshake.del();
    }

    /// timers.go:173-177 — arm the handshake retransmission after an
    /// initiation went out: `rekeyTimeout.PickOne()` + jitter.
    fn timers_handshake_initiated(&mut self) {
        let d = self.retransmit_handshake_timeout() + Self::jitter();
        self.timers.retransmit_handshake.mod_at(self.clock, d);
    }

    /// timers.go:180-188 — the handshake completed.
    fn timers_handshake_complete(&mut self) {
        self.timers.retransmit_handshake.del();
        self.timers.handshake_attempts = 0;
        self.timers.max_handshake_attempts = self.max_handshake_attempts();
        self.timers.sent_last_minute_handshake = false;
        // lastHandshakeNano: device statistics without a connect-layer
        // consumer (divergence 7).
    }

    /// timers.go:191-195 — a session keypair was derived: the
    /// zero-key-material deadline is `keychainExpireTime() * 3`.
    fn timers_session_derived(&mut self) {
        let d = self.keychain_expire_time() * 3;
        self.timers.zero_key_material.mod_at(self.clock, d);
    }

    /// timers.go:141-145 — after an authenticated DATA packet was sent:
    /// arm the new-handshake timer (`keepaliveTimeout.Hi() +
    /// rekeyTimeout.PickOne()` + jitter) unless one is pending.
    fn timers_data_sent(&mut self) {
        if !self.timers.new_handshake.is_pending() {
            let d = self.new_handshake_timeout() + Self::jitter();
            self.timers.new_handshake.mod_at(self.clock, d);
        }
    }

    /// timers.go:148-156 — after an authenticated DATA packet was
    /// received: arm (or re-arm via `needAnotherKeepalive`) the
    /// send-keepalive timer.
    fn timers_data_received(&mut self) {
        if !self.timers.send_keepalive.is_pending() {
            let d = self.send_keepalive_timeout();
            self.timers.send_keepalive.mod_at(self.clock, d);
        } else {
            self.timers.need_another_keepalive = true;
        }
    }

    /// Reference `keepKeyFreshSending` (send.go:291-300): rekey when
    /// the send nonce crosses `RekeyAfterMessages` or the keypair
    /// outlives `keyRefreshTimeoutSending` (the client is always the
    /// initiator, so the `isInitiator` conjunct is constant true).
    fn keep_key_fresh_sending(&mut self) {
        if !self.established {
            return;
        }
        let nonce = self.tunn.current_send_nonce();
        if nonce > REKEY_AFTER_MESSAGES || self.keypair_age() > self.key_refresh_timeout_sending() {
            let result = self.send_handshake_initiation(false);
            self.record(result);
        }
    }

    /// Reference `keepKeyFreshReceiving` (receive.go:58-68): at most
    /// once per minute (`sentLastMinuteHandshake`), rekey when the
    /// keypair outlives `keyRefreshTimeoutReceiving`.
    fn keep_key_fresh_receiving(&mut self) {
        if self.timers.sent_last_minute_handshake {
            return;
        }
        if self.established && self.keypair_age() > self.key_refresh_timeout_receiving() {
            self.timers.sent_last_minute_handshake = true;
            let result = self.send_handshake_initiation(false);
            self.record(result);
        }
    }

    /// Age of the current keypair on the session clock.
    fn keypair_age(&self) -> Duration {
        match self.keypair_created {
            Some(created) => self.clock.saturating_duration_since(created),
            None => Duration::MAX,
        }
    }

    // -- timeout functions (timers.go:228-317) --

    /// Reference `UintRange.IsZero` semantics: a zero range means
    /// "unset" (the device constants apply). Config shape: `None` is
    /// unset; `Some((0, 0))` is treated as unset for parity.
    fn timing(&self, range: Option<(u32, u32)>, default: u32) -> (u32, u32) {
        match range {
            Some((lo, hi)) if lo != 0 || hi != 0 => (lo, hi),
            _ => (default, default),
        }
    }

    /// Reference `UintRange.PickOne`: uniform value in `[lo, hi]`
    /// (`lo + fastrandn(hi - lo + 1)`).
    fn pick(&self, range: (u32, u32)) -> u32 {
        let (lo, hi) = range;
        rand::rngs::OsRng.gen_range(lo..=hi)
    }

    /// timers.go:228-236 — `rekeyTimeout.PickOne()` (default 5 s).
    fn retransmit_handshake_timeout(&self) -> Duration {
        let range = self.timing(self.amnezia.rekey_timeout, DEF_REKEY_TIMEOUT_SECS);
        Duration::from_secs(u64::from(self.pick(range)))
    }

    /// timers.go:238-246 — `keepaliveTimeout.PickOne()` (default 10 s).
    fn send_keepalive_timeout(&self) -> Duration {
        let range = self.timing(self.amnezia.keepalive_timeout, DEF_KEEPALIVE_TIMEOUT_SECS);
        Duration::from_secs(u64::from(self.pick(range)))
    }

    /// timers.go:248-260 — `keepaliveTimeout.Hi() + rekeyTimeout.PickOne()`
    /// (defaults 10 s + 5 s).
    fn new_handshake_timeout(&self) -> Duration {
        let keepalive = self.timing(self.amnezia.keepalive_timeout, DEF_KEEPALIVE_TIMEOUT_SECS);
        let rekey = self.timing(self.amnezia.rekey_timeout, DEF_REKEY_TIMEOUT_SECS);
        let secs = u64::from(keepalive.1) + u64::from(self.pick(rekey));
        Duration::from_secs(secs)
    }

    /// timers.go:262-270 — `rekeyAfterTime.PickOne()` (default 120 s).
    fn key_refresh_timeout_sending(&self) -> Duration {
        let range = self.timing(self.amnezia.rekey_after_time, DEF_REKEY_AFTER_SECS);
        Duration::from_secs(u64::from(self.pick(range)))
    }

    /// timers.go:272-288 — `max(0, rejectAfter.PickOne() −
    /// keepalive.Lo() − rekey.Lo())` (defaults 180 − 10 − 5 = 165 s).
    fn key_refresh_timeout_receiving(&self) -> Duration {
        let reject_range = self.timing(self.amnezia.reject_after_time, DEF_REJECT_AFTER_SECS);
        let keepalive_range =
            self.timing(self.amnezia.keepalive_timeout, DEF_KEEPALIVE_TIMEOUT_SECS);
        let rekey_range = self.timing(self.amnezia.rekey_timeout, DEF_REKEY_TIMEOUT_SECS);
        let secs = u64::from(self.pick(reject_range))
            .saturating_sub(u64::from(keepalive_range.0))
            .saturating_sub(u64::from(rekey_range.0));
        Duration::from_secs(secs)
    }

    /// timers.go:290-298 — `rejectAfterTime.Hi()` (default 180 s).
    fn keychain_expire_time(&self) -> Duration {
        let range = self.timing(self.amnezia.reject_after_time, DEF_REJECT_AFTER_SECS);
        Duration::from_secs(u64::from(range.1))
    }

    /// timers.go:300-308 — `rekeyTimeout.Lo()` (default 5 s): the
    /// initiation throttle.
    fn rekey_min_timeout(&self) -> Duration {
        let range = self.timing(self.amnezia.rekey_timeout, DEF_REKEY_TIMEOUT_SECS);
        Duration::from_secs(u64::from(range.0))
    }

    /// timers.go:310-317 — `maxHandshakeAttempts.PickOne()` (default
    /// `MaxTimerHandshakes` = 18).
    fn max_handshake_attempts(&self) -> u32 {
        match self.amnezia.max_handshake_attempts {
            Some(range) if range.0 != 0 || range.1 != 0 => self.pick(range),
            _ => MAX_TIMER_HANDSHAKES,
        }
    }

    /// Reference `fastrandn(RekeyTimeoutJitterMaxMs)` jitter
    /// (timers.go:143/175): uniform [0, 333] ms.
    fn jitter() -> Duration {
        Duration::from_millis(rand::rngs::OsRng.gen_range(0..REKEY_TIMEOUT_JITTER_MAX_MS))
    }

    /// peer.randomTrailer (send.go:564-574): the in-AEAD transport
    /// trailer draw. `!randomTrailers` → none (the alignment fallback
    /// is divergence 2); `window < packetSize` → zero; else
    /// `fastrandn(window − packetSize)` ∈ [0, space−1] (space 0 → 0,
    /// Go `fastrandn(0)` parity).
    fn transport_pad(&self, packet_size: usize) -> usize {
        if !self.amnezia.random_trailers {
            return 0;
        }
        if self.udp_window < packet_size {
            return 0;
        }
        let space = self.udp_window - packet_size;
        if space == 0 {
            return 0;
        }
        rand::rngs::OsRng.gen_range(0..space as u64) as usize
    }

    // ------------------------------------------------------------------
    // Timer service
    // ------------------------------------------------------------------

    /// Drive timer expirations against `now` (the session clock
    /// advances monotonically to it). The reference timers fire
    /// independently from goroutine timers; this layer evaluates them
    /// in a fixed order, each slot firing at most once per call (an
    /// expiration handler may re-arm other slots — mirrored from
    /// `expiredSendKeepalive`'s `needAnotherKeepalive` re-arm).
    ///
    /// Transport errors inside expiration handlers do not abort the
    /// sweep (the reference logs and continues): the first one is kept
    /// in [`WireGuardSession::take_error`].
    pub fn service(&mut self, now: Instant) {
        if now > self.clock {
            self.clock = now;
        }
        let now = self.clock;
        if self.timers.retransmit_handshake.expired_at(now) {
            self.timers.retransmit_handshake.del();
            self.expired_retransmit_handshake();
        }
        if self.timers.send_keepalive.expired_at(now) {
            self.timers.send_keepalive.del();
            self.expired_send_keepalive();
        }
        if self.timers.new_handshake.expired_at(now) {
            self.timers.new_handshake.del();
            self.expired_new_handshake();
        }
        if self.timers.zero_key_material.expired_at(now) {
            self.timers.zero_key_material.del();
            self.expired_zero_key_material();
        }
        if self.timers.persistent_keepalive.expired_at(now) {
            self.timers.persistent_keepalive.del();
            self.expired_persistent_keepalive();
        }
    }

    /// timers.go:80-110 — the attempt budget exhausted → giving up:
    /// cancel the keepalive timer, flush (DROP) the staged packets,
    /// arm the zero-key-material deadline. Otherwise count the
    /// attempt and retransmit the initiation.
    fn expired_retransmit_handshake(&mut self) {
        if self.timers.handshake_attempts > self.timers.max_handshake_attempts {
            // timersActive() is constant true for a live session
            // (isRunning && device up — the caller owns the lifecycle).
            self.timers.send_keepalive.del();
            // FlushStagedPackets (peer.go:242): drop, do NOT retry.
            self.staged.clear();
            if !self.timers.zero_key_material.is_pending() {
                let d = self.keychain_expire_time() * 3;
                self.timers.zero_key_material.mod_at(self.clock, d);
            }
        } else {
            self.timers.handshake_attempts += 1;
            let result = self.send_handshake_initiation(true);
            self.record(result);
        }
    }

    /// timers.go:112-120.
    fn expired_send_keepalive(&mut self) {
        let result = self.send_keepalive();
        self.record(result);
        if self.timers.need_another_keepalive {
            self.timers.need_another_keepalive = false;
            let d = self.send_keepalive_timeout();
            self.timers.send_keepalive.mod_at(self.clock, d);
        }
    }

    /// timers.go:122-127.
    fn expired_new_handshake(&mut self) {
        let result = self.send_handshake_initiation(false);
        self.record(result);
    }

    /// timers.go:129-132 → `ZeroAndFlushAll` (peer.go:219-243): every
    /// session key and staged packet dies; the UDP window SURVIVES
    /// (ZeroAndFlushAll does not touch it — parity).
    fn expired_zero_key_material(&mut self) {
        self.tunn.zero_and_flush();
        self.staged.clear();
        self.established = false;
        self.keypair_created = None;
    }

    /// timers.go:134-138.
    fn expired_persistent_keepalive(&mut self) {
        if self.keepalive_interval.unwrap_or(0) != 0 {
            let result = self.send_keepalive();
            self.record(result);
        }
    }

    /// Keep the first service-internal error (reference: log + continue).
    fn record(&mut self, result: Result<(), WireGuardConnectError>) {
        if let Err(err) = result {
            self.last_error.get_or_insert(err);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aeris_wireguard::WireGuardProxyConfig;
    use rand::RngCore as _;

    /// Random 32-byte key material. Any bytes form a valid X25519
    /// secret (clamping happens inside the curve code); this avoids
    /// feature-gated `random_from_rng` helpers — the same shape
    /// `WireGuardProxyConfig::build_tunn` consumes.
    fn random_key_bytes() -> [u8; 32] {
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        bytes
    }

    /// (private bytes, public bytes) of a fresh keypair.
    fn keypair_fixture() -> ([u8; 32], [u8; 32]) {
        let priv_bytes = random_key_bytes();
        let secret = boringtun::x25519::StaticSecret::from(priv_bytes);
        let pub_bytes = boringtun::x25519::PublicKey::from(&secret).to_bytes();
        (priv_bytes, pub_bytes)
    }

    fn b64(bytes: &[u8; 32]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    /// Build a spec with the given params (keys random per call).
    fn spec(amnezia: AmneziaWGParams, keepalive: Option<u16>) -> WireGuardNodeSpec {
        let (priv_key, pub_key) = keypair_fixture();
        let config = WireGuardProxyConfig::new(
            &b64(&priv_key),
            &b64(&pub_key),
            "127.0.0.1",
            9,
            &["10.0.0.0/8".to_string()],
            None,
            None,
            keepalive,
        )
        .expect("valid config");
        WireGuardNodeSpec {
            config,
            amnezia,
            dial: Default::default(),
            udp: false,
            remote_dns_resolve: false,
            dns: Vec::new(),
            refresh_server_ip_interval: None,
        }
    }

    /// A session over a loopback socket (client side); the peer address
    /// is a bound-but-unlistened local port — TX goes nowhere, which is
    /// fine for timer-shape tests.
    fn local_session(amnezia: AmneziaWGParams, keepalive: Option<u16>) -> WireGuardSession {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
        let addr = socket.local_addr().expect("local addr");
        WireGuardSession::with_socket(&spec(amnezia, keepalive), socket, addr).expect("session")
    }

    fn default_params() -> AmneziaWGParams {
        AmneziaWGParams::default()
    }

    /// Timer deadline of a slot, relative to the session clock.
    fn pending_after(session: &WireGuardSession, timer: &Timer) -> Option<Duration> {
        timer
            .deadline
            .map(|d| d.saturating_duration_since(session.clock))
    }

    // ------------------------------------------------------------------
    // Timeout functions (timers.go:228-317)
    // ------------------------------------------------------------------

    #[test]
    fn timeout_functions_defaults() {
        let s = local_session(default_params(), None);
        // Single-value ranges make PickOne deterministic.
        assert_eq!(s.retransmit_handshake_timeout(), Duration::from_secs(5));
        assert_eq!(s.send_keepalive_timeout(), Duration::from_secs(10));
        assert_eq!(s.new_handshake_timeout(), Duration::from_secs(15));
        assert_eq!(s.key_refresh_timeout_sending(), Duration::from_secs(120));
        // max(0, 180 - 10 - 5) = 165.
        assert_eq!(s.key_refresh_timeout_receiving(), Duration::from_secs(165));
        assert_eq!(s.keychain_expire_time(), Duration::from_secs(180));
        assert_eq!(s.rekey_min_timeout(), Duration::from_secs(5));
        assert_eq!(s.max_handshake_attempts(), MAX_TIMER_HANDSHAKES);
    }

    #[test]
    fn timeout_functions_config_ranges() {
        let mut amnezia = default_params();
        amnezia.rekey_after_time = Some((100, 120));
        amnezia.rekey_timeout = Some((3, 7));
        amnezia.reject_after_time = Some((150, 180));
        amnezia.keepalive_timeout = Some((5, 15));
        amnezia.max_handshake_attempts = Some((15, 20));
        let s = local_session(amnezia, None);
        // Lo/Hi/PickOne shapes per timers.go.
        assert_eq!(s.rekey_min_timeout(), Duration::from_secs(3));
        assert_eq!(s.keychain_expire_time(), Duration::from_secs(180));
        // newHandshake = keepalive.Hi (15) + rekey.PickOne ([3,7]).
        let nh = s.new_handshake_timeout();
        assert!(
            nh >= Duration::from_secs(18) && nh <= Duration::from_secs(22),
            "{nh:?}"
        );
        // keyRefreshReceiving = reject.PickOne ([150,180]) - keepalive.Lo (5)
        // - rekey.Lo (3) -> [142, 172].
        let kr = s.key_refresh_timeout_receiving();
        assert!(
            kr >= Duration::from_secs(142) && kr <= Duration::from_secs(172),
            "{kr:?}"
        );
        // keyRefreshSending = rekeyAfter.PickOne ([100,120]).
        let ks = s.key_refresh_timeout_sending();
        assert!(
            ks >= Duration::from_secs(100) && ks <= Duration::from_secs(120),
            "{ks:?}"
        );
        assert!((15..=20).contains(&s.max_handshake_attempts()));
    }

    #[test]
    fn zero_range_means_unset() {
        // Reference UintRange.IsZero: Some((0,0)) behaves as unset.
        let mut amnezia = default_params();
        amnezia.rekey_timeout = Some((0, 0));
        let s = local_session(amnezia, None);
        assert_eq!(s.rekey_min_timeout(), Duration::from_secs(5));
        assert_eq!(s.retransmit_handshake_timeout(), Duration::from_secs(5));
    }

    #[test]
    fn jitter_within_reference_bound() {
        // fastrandn(334) ∈ [0, 333] ms.
        for _ in 0..64 {
            let j = WireGuardSession::jitter();
            assert!(j < Duration::from_millis(334), "{j:?}");
        }
    }

    // ------------------------------------------------------------------
    // Handshake attempt budget: retransmit x18 -> giving up -> 540 s
    // ------------------------------------------------------------------

    #[test]
    fn retransmit_budget_then_giving_up() {
        let mut s = local_session(default_params(), None);
        let t0 = s.clock;
        // Stage data without a keypair: initiation + staged packet.
        s.send(&[1, 2, 3]).expect("send");
        assert_eq!(s.staged.len(), 1);
        assert!(s.timers.retransmit_handshake.is_pending());
        let first_sent = s.last_sent_handshake.expect("initiation sent");

        // 19 retry rounds (attempts 0..=18), each past the 5 s
        // retransmit timeout + jitter (<= 333 ms) and past the 5 s
        // throttle: step 6 s.
        let mut now = t0;
        for attempt in 0..19 {
            now += Duration::from_secs(6);
            s.service(now);
            assert_eq!(
                s.timers.handshake_attempts,
                attempt + 1,
                "attempt counter after round {attempt}"
            );
            // Throttle never blocks a retransmit (rekeyMinTimeout = 5 s
            // <= retransmit timeout 5 s + jitter).
            assert!(
                s.last_sent_handshake.expect("retransmitted") > first_sent,
                "retransmit #{attempt} went out"
            );
        }
        // Round 20: attempts (19) > max (18) -> giving up.
        now += Duration::from_secs(6);
        s.service(now);
        assert!(s.staged.is_empty(), "giving up flushes staged packets");
        // zeroKeyMaterial = keychainExpire.Hi() * 3 = 540 s, armed now.
        assert!(s.timers.zero_key_material.is_pending());
        let zkm = pending_after(&s, &s.timers.zero_key_material).expect("pending");
        // The deadline was set AT the giving-up instant: recompute
        // against that instant (service moved the clock).
        assert_eq!(zkm, Duration::from_secs(540));
        // sendKeepalive was cancelled (it was never armed here; the
        // giving-up Del is a no-op) — assert the flag machine instead.
        assert!(!s.timers.send_keepalive.is_pending());

        // After 540 s: ZeroAndFlushAll.
        s.service(now + Duration::from_secs(541));
        assert!(!s.established);
        assert!(s.keypair_created.is_none());
        // A fresh send after zeroing starts a NEW exchange (attempt
        // budget reset by the non-retry initiation).
        s.send(&[9]).expect("send after zero");
        assert_eq!(s.timers.handshake_attempts, 0);
        assert!(s.timers.retransmit_handshake.is_pending());
    }

    #[test]
    fn handshake_complete_resets_budget() {
        let mut s = local_session(default_params(), None);
        let t0 = s.clock;
        s.send(&[1]).expect("send");
        // Burn a few attempts.
        s.service(t0 + Duration::from_secs(6));
        s.service(t0 + Duration::from_secs(12));
        assert_eq!(s.timers.handshake_attempts, 2);
        // Simulate the response-RX hook sequence (timersHandshakeComplete).
        s.timers_handshake_complete();
        assert_eq!(s.timers.handshake_attempts, 0);
        // The budget was reloaded from the (default) config range.
        assert_eq!(s.timers.max_handshake_attempts, 18);
        assert!(!s.timers.sent_last_minute_handshake);
        assert!(!s.timers.retransmit_handshake.is_pending());
    }

    // ------------------------------------------------------------------
    // sendKeepalive timer + needAnotherKeepalive
    // ------------------------------------------------------------------

    #[test]
    fn send_keepalive_timer_shape() {
        let mut s = local_session(default_params(), None);
        let t0 = s.clock;
        // Data-RX hook: arm the keepalive timer (10 s default).
        s.timers_data_received();
        assert!(s.timers.send_keepalive.is_pending());
        let d = pending_after(&s, &s.timers.send_keepalive).expect("pending");
        assert_eq!(d, Duration::from_secs(10));
        // A second data RX while pending: needAnotherKeepalive.
        s.timers_data_received();
        assert!(s.timers.need_another_keepalive);
        // Expiration: SendKeepalive fires; without a keypair it stages
        // and requests an initiation (reference guard), then the
        // needAnother branch re-arms the timer (10 s).
        s.service(t0 + Duration::from_secs(11));
        assert!(!s.timers.need_another_keepalive);
        assert!(s.timers.send_keepalive.is_pending(), "re-armed");
        let d = pending_after(&s, &s.timers.send_keepalive).expect("pending");
        assert_eq!(d, Duration::from_secs(10));
        // The staged keepalive waits for a keypair (guard path).
        assert!(s.staged.iter().all(|p| p.is_keepalive));
    }

    #[test]
    fn authenticated_sent_cancels_keepalive() {
        let mut s = local_session(default_params(), None);
        s.timers_data_received();
        assert!(s.timers.send_keepalive.is_pending());
        // Any authenticated packet sent cancels it (timers.go:159-163).
        s.timers_any_authenticated_packet_sent();
        assert!(!s.timers.send_keepalive.is_pending());
        // Any authenticated packet received cancels newHandshake.
        s.timers_data_sent();
        assert!(s.timers.new_handshake.is_pending());
        s.timers_any_authenticated_packet_received();
        assert!(!s.timers.new_handshake.is_pending());
    }

    // ------------------------------------------------------------------
    // newHandshake timer (data sent, no reply)
    // ------------------------------------------------------------------

    #[test]
    fn new_handshake_timeout_and_fire() {
        let mut s = local_session(default_params(), None);
        let t0 = s.clock;
        s.timers_data_sent();
        // keepaliveTimeout.Hi (10) + rekeyTimeout.PickOne (5) + jitter
        // (<= 333 ms) = [15, 15.333] s.
        let d = pending_after(&s, &s.timers.new_handshake).expect("pending");
        assert!(
            d >= Duration::from_secs(15) && d <= Duration::from_millis(15_333),
            "{d:?}"
        );
        // Expiration: a fresh (non-retry) initiation.
        s.service(t0 + Duration::from_secs(16));
        assert!(s.last_sent_handshake.is_some());
        // Data sent while newHandshake pending: no re-arm (timers.go:142).
        s.timers_data_sent();
        // (unchanged — the pending deadline survives)
    }

    // ------------------------------------------------------------------
    // persistent keepalive
    // ------------------------------------------------------------------

    #[test]
    fn persistent_keepalive_traversal_arms() {
        let mut s = local_session(default_params(), Some(30));
        let t0 = s.clock;
        s.timers_any_authenticated_packet_traversal();
        let d = pending_after(&s, &s.timers.persistent_keepalive).expect("pending");
        assert_eq!(d, Duration::from_secs(30));
        // Expiration fires SendKeepalive (staged-empty -> keepalive ->
        // guard: no keypair -> initiation, keepalive stays staged).
        s.service(t0 + Duration::from_secs(31));
        assert!(s.staged.iter().any(|p| p.is_keepalive));
        // Zero interval: the traversal hook never arms.
        let mut s2 = local_session(default_params(), Some(0));
        s2.timers_any_authenticated_packet_traversal();
        assert!(!s2.timers.persistent_keepalive.is_pending());
        // Absent interval: same.
        let mut s3 = local_session(default_params(), None);
        s3.timers_any_authenticated_packet_traversal();
        assert!(!s3.timers.persistent_keepalive.is_pending());
    }

    // ------------------------------------------------------------------
    // Initiation throttle (rekeyMinTimeout)
    // ------------------------------------------------------------------

    #[test]
    fn initiation_throttle() {
        let mut s = local_session(default_params(), None);
        let t0 = s.clock;
        s.send(&[1]).expect("first send");
        let first = s.last_sent_handshake.expect("initiation");
        // A second staged send 1 s later: the throttle (5 s) suppresses
        // the initiation; the packet stays staged.
        s.clock = t0 + Duration::from_secs(1);
        s.send(&[2]).expect("second send");
        assert_eq!(s.last_sent_handshake, Some(first), "throttled");
        assert_eq!(s.staged.len(), 2);
        // Past the throttle: a fresh initiation resets the budget.
        s.clock = t0 + Duration::from_secs(6);
        s.send(&[3]).expect("third send");
        assert!(s.last_sent_handshake.expect("fresh initiation") > first);
        assert_eq!(s.timers.handshake_attempts, 0, "non-retry reset");
    }

    // ------------------------------------------------------------------
    // Key freshness (sending / receiving)
    // ------------------------------------------------------------------

    #[test]
    fn key_fresh_sending_age_triggers_rekey() {
        let mut s = local_session(default_params(), None);
        let t0 = s.clock;
        // Established with an old keypair (121 s > 120 s default).
        s.established = true;
        s.keypair_created = Some(t0 - Duration::from_secs(121));
        s.last_sent_handshake = Some(t0 - Duration::from_secs(60));
        s.keep_key_fresh_sending();
        assert!(
            s.last_sent_handshake.expect("rekey initiation") > t0 - Duration::from_secs(60),
            "rekey went out"
        );
        // Fresh keypair: no rekey (nonce path unreachable in tests —
        // 2^60 packets; the age path is the observable twin).
        let mut s2 = local_session(default_params(), None);
        s2.established = true;
        s2.keypair_created = Some(s2.clock);
        let before = s2.last_sent_handshake;
        s2.keep_key_fresh_sending();
        assert_eq!(s2.last_sent_handshake, before);
    }

    #[test]
    fn key_fresh_receiving_once_per_minute() {
        let mut s = local_session(default_params(), None);
        let t0 = s.clock;
        s.established = true;
        // 166 s > 165 s default (reject.Hi 180 - keepalive.Lo 10 -
        // rekey.Lo 5).
        s.keypair_created = Some(t0 - Duration::from_secs(166));
        s.keep_key_fresh_receiving();
        assert!(s.timers.sent_last_minute_handshake);
        assert!(s.last_sent_handshake.is_some());
        // Second call within the same minute: suppressed.
        let sent = s.last_sent_handshake.expect("initiation");
        s.keep_key_fresh_receiving();
        assert_eq!(s.last_sent_handshake, Some(sent), "once per minute");
        // handshakeComplete clears the flag (timers.go:186).
        s.timers_handshake_complete();
        assert!(!s.timers.sent_last_minute_handshake);
    }

    // ------------------------------------------------------------------
    // Staged queue semantics
    // ------------------------------------------------------------------

    #[test]
    fn staged_overflow_drops_oldest() {
        let mut s = local_session(default_params(), None);
        for i in 0..(MAX_STAGED_PACKETS + 5) {
            s.send(&[i as u8]).expect("send");
        }
        // Overflow drops the OLDEST (send.go:424-430): the queue holds
        // the newest MAX_STAGED_PACKETS... but note every send also
        // runs the guard (no keypair -> initiation, staged stays), so
        // the queue never drains.
        assert_eq!(s.staged.len(), MAX_STAGED_PACKETS);
        assert_eq!(s.staged.front().map(|p| p.content[0]), Some(5u8));
    }

    #[test]
    fn keepalive_waits_for_keypair_then_flushes() {
        let mut s = local_session(default_params(), None);
        // No keypair: SendKeepalive stages the keepalive and the guard
        // turns the flush into an initiation request.
        s.send_keepalive().expect("keepalive");
        assert_eq!(s.staged.len(), 1);
        assert!(s.staged[0].is_keepalive);
        assert!(s.last_sent_handshake.is_some());
        // With a keypair present the flush transmits (boringtun needs a
        // real session — covered by the loopback test below).
    }

    // ------------------------------------------------------------------
    // UDP window adaptivity
    // ------------------------------------------------------------------

    #[test]
    fn window_starts_default_and_resets() {
        let s = local_session(default_params(), None);
        assert_eq!(s.udp_window(), DEFAULT_UDP_WINDOW);
        let mut s = s;
        s.udp_window = 900;
        s.reset_udp_window();
        assert_eq!(s.udp_window(), DEFAULT_UDP_WINDOW);
    }

    #[test]
    fn rx_window_grows_from_message_shape() {
        let mut s = local_session(default_params(), None);
        // S4 = 0 default: candidate = msg_len - 16.
        s.update_rx_window(200); // content 168 -> candidate 184 < 500.
        assert_eq!(s.udp_window(), DEFAULT_UDP_WINDOW);
        s.update_rx_window(600); // content 568 -> candidate 584 > 500.
        assert_eq!(s.udp_window(), 584);
        // S4 participates (peer.go:518 formula).
        let mut amnezia = default_params();
        amnezia.s4 = 12;
        let mut s = local_session(amnezia, None);
        s.update_rx_window(600); // 12 + 16 + 568 = 596.
        assert_eq!(s.udp_window(), 596);
    }

    #[test]
    fn transport_pad_policy() {
        // randomTrailers off: no pad.
        let s = local_session(default_params(), None);
        assert_eq!(s.transport_pad(100), 0);
        // On: pad ∈ [0, window - packetSize); zero when the window is
        // exhausted (peer.randomTrailer, send.go:564-574).
        let mut amnezia = default_params();
        amnezia.random_trailers = true;
        let s = local_session(amnezia, None);
        // window 500, packetSize 100 -> [0, 400).
        for _ in 0..64 {
            let pad = s.transport_pad(100);
            assert!(pad < 400, "{pad}");
        }
        // packetSize == window -> 0 (fastrandn(0) parity).
        assert_eq!(s.transport_pad(500), 0);
        // packetSize > window -> 0.
        assert_eq!(s.transport_pad(501), 0);
    }

    // ------------------------------------------------------------------
    // Loopback: client session <-> raw server Tunn (socket pair)
    // ------------------------------------------------------------------

    /// A minimal valid IPv4 packet (40 bytes: 20-byte header with
    /// total-length 40 + 20 zero payload bytes).
    fn minimal_ipv4() -> Vec<u8> {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45; // version + IHL
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes()); // total length
        pkt[8] = 0x40; // TTL
        pkt[9] = 6; // protocol: TCP
        pkt[12..16].copy_from_slice(&[127, 0, 0, 1]); // src
        pkt[16..20].copy_from_slice(&[127, 0, 0, 1]); // dst
        pkt
    }

    /// One full client/server handshake over loopback sockets, then a
    /// data round trip. Exercises: staging guard, initiation, response
    /// hooks, built-in-keepalive discard + own keepalive, staged flush,
    /// data RX hooks, window updates.
    #[test]
    fn loopback_full_handshake_and_data() {
        let (client_priv, client_pub) = keypair_fixture();
        let (server_priv, server_pub) = keypair_fixture();
        // Server-side raw Tunn (no obfuscation: default params are
        // wire-transparent, so the session and the raw Tunn interoperate
        // byte-for-byte).
        let mut tunn = boringtun::noise::Tunn::new(
            boringtun::x25519::StaticSecret::from(server_priv),
            boringtun::x25519::PublicKey::from(client_pub),
            None,
            None,
            7,
            None,
        );
        let server_socket = UdpSocket::bind("127.0.0.1:0").expect("server bind");
        let server_addr = server_socket.local_addr().expect("server addr");
        let client_socket = UdpSocket::bind("127.0.0.1:0").expect("client bind");
        let client_addr = client_socket.local_addr().expect("client addr");

        // Client spec with the MATCHING server public key.
        let config = WireGuardProxyConfig::new(
            &b64(&client_priv),
            &b64(&server_pub),
            "127.0.0.1",
            9,
            &["10.0.0.0/8".to_string()],
            None,
            None,
            None,
        )
        .expect("config");
        let spec = WireGuardNodeSpec {
            config,
            amnezia: default_params(),
            dial: Default::default(),
            udp: false,
            remote_dns_resolve: false,
            dns: Vec::new(),
            refresh_server_ip_interval: None,
        };
        let mut session =
            WireGuardSession::with_socket(&spec, client_socket, server_addr).expect("session");

        // 1. Client sends data without a keypair: staged + initiation.
        let plaintext = minimal_ipv4();
        session.send(&plaintext).expect("client send");
        assert!(!session.established());
        assert_eq!(session.staged.len(), 1);

        // 2. Server receives the initiation, answers with the response
        //    (the built-in keepalive is formed CLIENT-side when the
        //    response is processed — divergence 4 discards it there).
        let mut buf = [0u8; 2048];
        let n = server_socket
            .recv(&mut buf)
            .expect("server recv initiation");
        let mut resp = [0u8; 2048];
        match tunn.decapsulate(None, &buf[..n], &mut resp) {
            TunnResult::WriteToNetwork(w) => {
                server_socket.send_to(w, client_addr).unwrap();
            }
            other => panic!("server did not answer: {other:?}"),
        }

        // 3. Client receives the response: established, hooks, own
        //    keepalive + staged flush go out.
        let reply = session.recv().expect("client recv");
        assert!(reply.is_none(), "response yields no tunnel packet");
        assert!(session.established());
        assert!(session.keypair_created.is_some());
        // zeroKeyMaterial armed at 540 s (sessionDerived).
        assert!(session.timers.zero_key_material.is_pending());
        let zkm = pending_after(&session, &session.timers.zero_key_material).expect("pending");
        assert_eq!(zkm, Duration::from_secs(540));
        // retransmit cancelled (handshakeComplete).
        assert!(!session.timers.retransmit_handshake.is_pending());
        // The staged data packet flushed through the TX path.
        assert!(session.staged.is_empty());

        // 4. Server processes the flushed data; answers with a tunnel
        //    packet of its own. NOTE: the response-RX produced NO
        //    keepalive here — the reference `SendKeepalive` queues one
        //    only when the staged queue is EMPTY (send.go:89), and the
        //    staged data packet was pending; the flush carried data
        //    only (send.go:103). The keepalive RX shape has its own
        //    test below.
        let mut got_data = false;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        server_socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .ok();
        while !got_data {
            assert!(
                std::time::Instant::now() < deadline,
                "server saw no staged data"
            );
            let n = match server_socket.recv(&mut buf) {
                Ok(n) => n,
                Err(_) => continue,
            };
            let mut dec = [0u8; 2048];
            if let TunnResult::WriteToTunnelV4(p, _src) =
                tunn.decapsulate(None, &buf[..n], &mut dec)
            {
                got_data = true;
                assert_eq!(p, &plaintext[..], "staged data round trip");
                // Echo a minimal IPv4 packet back to the client.
                let echo = minimal_ipv4();
                let mut enc = [0u8; 2048];
                if let TunnResult::WriteToNetwork(w) = tunn.encapsulate(&echo, &mut enc) {
                    server_socket.send_to(w, client_addr).unwrap();
                }
            }
        }

        // 5. Client receives the echoed tunnel packet: data hooks fire.
        let packet = session.recv().expect("client recv echo").expect("packet");
        assert_eq!(packet, minimal_ipv4());
        // Data-RX hooks: sendKeepalive armed (10 s default).
        assert!(session.timers.send_keepalive.is_pending());
        let d = pending_after(&session, &session.timers.send_keepalive).expect("pending");
        assert_eq!(d, Duration::from_secs(10));
        // Data sent earlier armed newHandshake; the RX cancelled it.
        assert!(!session.timers.new_handshake.is_pending());
        // Window did not shrink below the observed shapes.
        assert!(session.udp_window() >= DEFAULT_UDP_WINDOW);
    }

    /// Keepalive RX shape: an empty-content transport packet arms the
    /// keepalive timer but NOT the data-received hook (reference
    /// receive.go:523-526 vs 581-583). Driven through the same loopback
    /// fixture: the server sends a keepalive, the client processes it.
    #[test]
    fn loopback_keepalive_rx_shape() {
        let (client_priv, client_pub) = keypair_fixture();
        let (server_priv, server_pub) = keypair_fixture();
        let mut tunn = boringtun::noise::Tunn::new(
            boringtun::x25519::StaticSecret::from(server_priv),
            boringtun::x25519::PublicKey::from(client_pub),
            None,
            None,
            7,
            None,
        );
        let server_socket = UdpSocket::bind("127.0.0.1:0").expect("server bind");
        let server_addr = server_socket.local_addr().expect("server addr");
        let client_socket = UdpSocket::bind("127.0.0.1:0").expect("client bind");
        let client_addr = client_socket.local_addr().unwrap();
        let config = WireGuardProxyConfig::new(
            &b64(&client_priv),
            &b64(&server_pub),
            "127.0.0.1",
            9,
            &["10.0.0.0/8".to_string()],
            None,
            None,
            None,
        )
        .expect("config");
        let spec = WireGuardNodeSpec {
            config,
            amnezia: default_params(),
            dial: Default::default(),
            udp: false,
            remote_dns_resolve: false,
            dns: Vec::new(),
            refresh_server_ip_interval: None,
        };
        let mut session =
            WireGuardSession::with_socket(&spec, client_socket, server_addr).expect("session");

        // Handshake (same dance as above, condensed).
        session.send(&minimal_ipv4()).expect("send");
        let mut buf = [0u8; 2048];
        let mut resp = [0u8; 2048];
        let n = server_socket.recv(&mut buf).expect("initiation");
        if let TunnResult::WriteToNetwork(w) = tunn.decapsulate(None, &buf[..n], &mut resp) {
            server_socket.send_to(w, client_addr).unwrap();
        } else {
            panic!("no response");
        }
        session.recv().expect("response");
        assert!(session.established());
        // Drain the flushed keepalive + data on the server.
        server_socket
            .set_read_timeout(Some(Duration::from_millis(200)))
            .ok();
        let mut dec = [0u8; 2048];
        let mut saw_data = false;
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            let n = match server_socket.recv(&mut buf) {
                Ok(n) => n,
                Err(_) => break,
            };
            if let TunnResult::WriteToTunnelV4(_, _) = tunn.decapsulate(None, &buf[..n], &mut dec) {
                saw_data = true;
                break;
            }
        }
        assert!(saw_data);

        // Server sends a bare keepalive (empty content).
        let mut ka_buf = [0u8; 2048];
        if let TunnResult::WriteToNetwork(w) = tunn.encapsulate(&[], &mut ka_buf) {
            server_socket.send_to(w, client_addr).unwrap();
        } else {
            panic!("server keepalive not formed");
        }

        // Client processes it: Done shape -> window + batch hooks, but
        // no data-received hook. Pre-arm a distinguishing state: clear
        // any pending sendKeepalive first (the flush keepalive sent
        // earlier cancelled it via the sent-hook).
        session.timers.send_keepalive.del();
        let reply = session.recv().expect("keepalive recv");
        assert!(reply.is_none(), "keepalive yields no tunnel packet");
        // Batch hooks ran (received cancels newHandshake); the
        // data-received hook did NOT arm sendKeepalive.
        assert!(
            !session.timers.send_keepalive.is_pending(),
            "keepalive RX must not arm sendKeepalive"
        );
    }

    // ------------------------------------------------------------------
    // A8.5: v1.5 junk selection (send.go:130-150 + the itime state
    // machine of special_handshake_handler.go:43-71)
    // ------------------------------------------------------------------

    /// Params with distinguishable I/J chain literals + itime=10 (via
    /// the conf parser — the v1.5 keys are accepted there).
    fn junk_params() -> AmneziaWGParams {
        let lines: Vec<String> = vec![
            "I1 = <b 0xAAAAAAAA>".to_string(),
            "J1 = <b 0xBBBBBBBB>".to_string(),
            "Jc = 1".to_string(),
            "Jmin = 8".to_string(),
            "Jmax = 8".to_string(),
            "Itime = 10".to_string(),
        ];
        aeris_wireguard::parse_amneziawg_params(&lines).expect("parse")
    }

    /// A session whose peer is a SEPARATE bound socket — the initiation
    /// batches land there for inspection (loopback UDP delivery to a
    /// bound socket is immediate).
    fn local_session_with_peer(amnezia: AmneziaWGParams) -> (WireGuardSession, UdpSocket) {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
        let peer = UdpSocket::bind("127.0.0.1:0").expect("peer bind");
        let peer_addr = peer.local_addr().expect("peer addr");
        let session = WireGuardSession::with_socket(&spec(amnezia, None), socket, peer_addr)
            .expect("session");
        (session, peer)
    }

    /// Drain every datagram currently queued at the peer socket (the
    /// generous read timeout only fires on an empty buffer).
    fn drain(peer: &UdpSocket) -> Vec<Vec<u8>> {
        peer.set_read_timeout(Some(Duration::from_millis(300)))
            .expect("timeout");
        let mut out = Vec::new();
        let mut buf = vec![0u8; 2048];
        while let Ok(n) = peer.recv(&mut buf) {
            out.push(buf[..n].to_vec());
        }
        out
    }

    #[test]
    fn initiation_junk_selection_itime_state_machine() {
        let (mut s, peer) = local_session_with_peer(junk_params());
        let t0 = s.clock;

        // 1. First initiation: the special chains fire (reference
        //    isFirstDone branch); batch = I1 decoy + Jc junk + wire.
        s.send_handshake_initiation(false).expect("send");
        let batch = drain(&peer);
        assert_eq!(batch.len(), 3, "I1 + Jc junk + initiation");
        assert_eq!(&batch[0][..4], &[0xaa, 0xaa, 0xaa, 0xaa], "I1 head");
        assert_eq!(batch[1].len(), 8, "Jc junk size");
        assert!(s.special_junk_fired);
        assert_eq!(s.next_special_junk, Some(t0 + Duration::from_secs(10)));

        // 2. Within itime (past the 5 s throttle): suppressed → the
        //    controlled chains ride instead; the window is NOT
        //    re-armed (the reference updates nextItime only on a fire,
        //    special_handshake_handler.go:56).
        s.clock = t0 + Duration::from_secs(6);
        s.send_handshake_initiation(false).expect("send");
        let batch = drain(&peer);
        assert_eq!(batch.len(), 3, "J1 + Jc junk + initiation");
        assert_eq!(&batch[0][..4], &[0xbb, 0xbb, 0xbb, 0xbb], "J1 head");
        assert_eq!(s.next_special_junk, Some(t0 + Duration::from_secs(10)));

        // 3. Past itime: the special chains fire again.
        s.clock = t0 + Duration::from_secs(11);
        s.send_handshake_initiation(false).expect("send");
        let batch = drain(&peer);
        assert_eq!(&batch[0][..4], &[0xaa, 0xaa, 0xaa, 0xaa], "I1 head");
        assert_eq!(s.next_special_junk, Some(t0 + Duration::from_secs(21)));

        // 4. Throttled initiation (< 5 s since the last): nothing
        //    leaves and the selection state must NOT advance (the
        //    draw happens after the throttle gate).
        s.clock = t0 + Duration::from_secs(13);
        s.send_handshake_initiation(false).expect("send");
        assert!(
            drain(&peer).is_empty(),
            "throttled initiation sends nothing"
        );
        assert_eq!(s.next_special_junk, Some(t0 + Duration::from_secs(21)));
    }

    #[test]
    fn initiation_junk_itime_unset_fires_every_initiation() {
        // itime None → the reference default (ITimeout 0 →
        // nextItime = now + 0, special_handshake_handler.go:56): the
        // special chains fire on every initiation.
        let mut params = junk_params();
        params.itime = None;
        let (mut s, peer) = local_session_with_peer(params);
        let t0 = s.clock;
        for step in 0..3 {
            s.clock = t0 + Duration::from_secs(6 * (step + 1));
            s.send_handshake_initiation(false).expect("send");
            let batch = drain(&peer);
            assert_eq!(&batch[0][..4], &[0xaa, 0xaa, 0xaa, 0xaa], "step {step}");
        }
    }

    #[test]
    fn initiation_junk_no_special_chains_means_controlled_only() {
        // Reference: GenerateSpecialJunk early-returns nil when the
        // I chains are undefined (state untouched, lines 44-46) →
        // the controlled chains ride EVERY initiation (they have no
        // throttle of their own, lines 65-71).
        let mut params = junk_params();
        params.chains.clear();
        let (mut s, peer) = local_session_with_peer(params);
        let t0 = s.clock;
        for step in 0..3 {
            s.clock = t0 + Duration::from_secs(6 * (step + 1));
            s.send_handshake_initiation(false).expect("send");
            let batch = drain(&peer);
            assert_eq!(&batch[0][..4], &[0xbb, 0xbb, 0xbb, 0xbb], "step {step}");
        }
        assert!(
            !s.special_junk_fired,
            "undefined chains never mark first-done"
        );
        assert_eq!(s.next_special_junk, None);
    }

    #[test]
    fn initiation_junk_classic_shape_unchanged() {
        // Classic AWG v1 shape (I chains, no J/itime): special fires
        // every initiation; the batch shape equals the pre-A8.5
        // initiation batch (decoys + junk + wire) — the owner's prod
        // path keeps its wire pattern.
        let mut params = junk_params();
        params.controlled_chains.clear();
        params.itime = None;
        let (mut s, peer) = local_session_with_peer(params);
        let t0 = s.clock;
        for step in 0..2 {
            s.clock = t0 + Duration::from_secs(6 * (step + 1));
            s.send_handshake_initiation(false).expect("send");
            let batch = drain(&peer);
            assert_eq!(batch.len(), 3, "step {step}");
            assert_eq!(&batch[0][..4], &[0xaa, 0xaa, 0xaa, 0xaa], "step {step}");
            assert_eq!(batch[1].len(), 8, "step {step}");
        }
    }
}
