//! A8.2 (часть 2): the WireGuard tunnel bridge — the runtime driver of
//! [`WireGuardSession`] in the TUN shape (owner decision 26.12: «TUN-форма
//! как у эталона» — the session binds to the runtime TUN device; the
//! packet source/sink is the existing TUN policy surface, the
//! [`TunDevice`] abstraction: the Wintun adapter for the System stack,
//! the test double for deterministic gates, any future RIPS source by
//! implementing the same trait).
//!
//! # Reference shape (amneziawg-go @ `1015ffbe`, `device/`)
//!
//! The reference device runs three concurrent routines:
//! `RoutineReadFromTUN` (TUN frames → `StagePackets` →
//! `SendStagedPackets`, send.go:384-387/417-446), the sequential
//! receiver (UDP datagrams → decrypt → TUN write, receive.go) and the
//! timer goroutine (timers.go). This bridge mirrors the same data path
//! as SYNCHRONOUS event-loop phases under the `tun_runtime` discipline
//! (blocking loop on a dedicated thread, stop handle, injected pause,
//! graceful shutdown, every drop rides a counter — AGENTS §2):
//!
//! 1. **TX phase** — drain the device ring (`read_frame` → `None` ends
//!    the drain) into [`WireGuardSession::send`];
//! 2. **RX phase** — bounded drain of [`WireGuardSession::recv`]
//!    (the session maps the socket read-timeout idle to `None`; the
//!    timeout policy is caller-owned — the bridge applies its config at
//!    construction) into `device.write_frame`;
//! 3. **tick grid** — [`WireGuardSession::service`] at
//!    `tick_interval_ms` + error surfacing through `take_error`.
//!
//! # MTU policy
//!
//! The reference `DefaultMTU = 1420` (device/tun.go:14): a WG tunnel
//! profile starts its device with [`WG_TUNNEL_DEFAULT_MTU`]. The bridge
//! itself never sets the MTU (the device start contract owns it —
//! [`WintunTunDevice::start`](aeris_tun) takes the MTU parameter) and
//! honours the device boundary: an RX plaintext over the device MTU is
//! a `FrameTooLarge` device error → counted drop, never a crash
//! (divergence 3 below).
//!
//! # Documented divergences from the reference (bridge scope)
//!
//! 1. **Phase batching**: the reference pipelines through goroutine
//!    queues; the bridge batches per loop iteration (mirrors session
//!    divergence 1 — timer state after any sequence is identical).
//! 2. **RX drain cap** (`rx_drain_cap`, mirrors the pipeline poll cap):
//!    the reference receiver queue is unbounded; a flood of pending
//!    datagrams finishes on the next iteration.
//! 3. **Oversize RX**: the reference reads/writes TUN bounded by
//!    `MaxContentSize` (tun.go:16-50) with platform-specific write
//!    failure; the bridge drops over-MTU plaintext with a counter at
//!    the device boundary (the device layer owns frame policy).
//! 4. **Close**: staged packets without a keypair die with the session
//!    (the reference giving-up path drops them too —
//!    `FlushStagedPackets`, timers.go:80-110); the shutdown runs ONE
//!    residual TX/RX pass each, the remainder drops (counters keep the
//!    honest picture).
//! 5. **RX errors**: counted, the phase ends (the reference receiver
//!    logs and retries in its loop; the bridge surfaces through the
//!    stats instead of spinning).
//!
//! # Boundaries (documented, not silently missing)
//!
//! - No composition root yet: the bridge is a component; the
//!   config-document assembly (which profile selects the WG tunnel
//!   path) is P3-E, the same boundary the payload pipeline ships under.
//! - Routing/WFP/iphlpapi system integration: stage 9 / d4c (the
//!   killswitch permit filters already key on the TUN interface index).
//! - WG as a dialer-proxy underlay (tunneled flows of OTHER protocols):
//!   stages 9/11/12 (journal decision :5523) — out of this slice.
//! - The server role stays out of scope (session divergence 9).
//! - CLI surface: A8.4.

use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use aeris_connect::wireguard::{WireGuardConnectError, WireGuardNodeSpec, WireGuardSession};
use aeris_tun::{FrameWrite, TunDevice, TunError};

use crate::tun_runtime::{IdlePause, StopHandle, SystemPause};

/// The reference `DefaultMTU` (amneziawg-go device/tun.go:14) — the
/// policy anchor for a WG tunnel profile device start. The bridge never
/// sets the MTU itself (the device start contract owns it); the
/// constant exists so the composition and the gates share one spelling.
pub const WG_TUNNEL_DEFAULT_MTU: u32 = 1420;

/// The bridge timing knobs (contract decision 10 mirror: every knob
/// injectable — the tests run on synthetic instants and gated pauses
/// without real delays).
#[derive(Clone, Debug)]
pub struct WgTunnelConfig {
    /// The tick grid period in milliseconds (the timer service runs on
    /// the grid; the default mirrors `RuntimeConfig` — 100).
    pub tick_interval_ms: u64,
    /// The socket read timeout in milliseconds the bridge applies at
    /// construction (the caller-owned timeout policy of the session
    /// module docs; `0` gives poll semantics — `recv` maps the instant
    /// idle to `None`). The default 20 paces an idle loop without
    /// measurable latency on the active path.
    pub recv_timeout_ms: u64,
    /// The RX datagrams drained per iteration (mirrors the pipeline
    /// poll cap — divergence 2). The default 64.
    pub rx_drain_cap: usize,
    /// The empty-iteration pause in milliseconds (the device contract
    /// leaves the wait to the caller; the default mirrors
    /// `RuntimeConfig` — 1).
    pub idle_sleep_ms: u64,
}

impl Default for WgTunnelConfig {
    fn default() -> Self {
        Self {
            tick_interval_ms: 100,
            recv_timeout_ms: 20,
            rx_drain_cap: 64,
            idle_sleep_ms: 1,
        }
    }
}

impl WgTunnelConfig {
    /// The socket read timeout as the session consumes it.
    fn recv_timeout(&self) -> Option<Duration> {
        Some(Duration::from_millis(self.recv_timeout_ms))
    }

    /// The tick grid period as a duration.
    fn tick_interval(&self) -> Duration {
        Duration::from_millis(self.tick_interval_ms)
    }
}

/// The final loop snapshot (the `RuntimeStats` mirror: every drop rides
/// a counter, AGENTS §2 — no hidden error paths).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WgTunnelStats {
    /// Loop iterations completed (the shutdown pass does not count).
    pub iterations: u64,
    /// Device frames fed into the session TX path.
    pub tx_frames: u64,
    /// Tunnel packets written back to the device.
    pub rx_frames: u64,
    /// Plaintext bytes into the tunnel (TX frames).
    pub tx_bytes: u64,
    /// Plaintext bytes out of the tunnel (written RX frames).
    pub rx_bytes: u64,
    /// RX plaintexts over the device MTU (divergence 3 — dropped at the
    /// device boundary).
    pub dropped_oversize: u64,
    /// RX frames dropped by a full send ring (the device contract
    /// drops with its own diagnostic counter too).
    pub dropped_ring_full: u64,
    /// `session.send` errors (surfaced, the drain continues — the
    /// reference logs and continues).
    pub send_errors: u64,
    /// `session.recv` errors (divergence 5 — counted, the phase ends).
    pub recv_errors: u64,
    /// Timer-service errors surfaced through `take_error`.
    pub timer_errors: u64,
    /// The last surfaced error message (typed diagnostics only — key
    /// material never rides the error channel).
    pub last_error: Option<String>,
    /// `true` when the stop handle ended the loop (the
    /// `RuntimeStats::graceful` mirror); a device error ends it with
    /// `false`.
    pub graceful: bool,
}

/// The outcome of one pump phase: either the phase completed (the flag
/// tells whether any frame moved — the empty-iteration pause gating
/// mirror of the `tun_runtime` discipline) or the device refused and
/// the loop ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PumpOutcome {
    /// The phase completed; the flag reports frame movement.
    Moved(bool),
    /// The device refused (closed/inactive): the loop ends.
    DeviceError(TunError),
}

/// The WireGuard tunnel bridge: one session + one device + the phase
/// discipline. Build it over a prepared session ([`WgTunnel::new`] /
/// [`WgTunnel::connect`]), drive `step` per iteration in tests, `run`
/// (or [`start_wg`] on a dedicated thread) in production composition.
pub struct WgTunnel<D: TunDevice> {
    session: WireGuardSession,
    device: D,
    config: WgTunnelConfig,
    stats: WgTunnelStats,
    last_tick: Instant,
}

impl<D: TunDevice> WgTunnel<D> {
    /// Build the bridge over a prepared session and device. The
    /// configured socket read timeout is applied at construction (the
    /// caller-owned timeout policy of the session module docs); a
    /// timeout failure surfaces typed (no hidden error paths).
    pub fn new(
        mut session: WireGuardSession,
        device: D,
        config: WgTunnelConfig,
    ) -> Result<Self, WireGuardConnectError> {
        session.set_recv_timeout(config.recv_timeout())?;
        Ok(Self {
            session,
            device,
            config,
            stats: WgTunnelStats::default(),
            last_tick: Instant::now(),
        })
    }

    /// The async composition entry: resolve the node endpoint and build
    /// the session (DNS like the one-shot handshake path), then the
    /// bridge over the given device.
    pub async fn connect(
        spec: &WireGuardNodeSpec,
        device: D,
        config: WgTunnelConfig,
    ) -> Result<Self, WireGuardConnectError> {
        // M-15б-2б: standalone CLI-мост (tun_wg_command) — системный
        // путь (без контекста DNS-политики; прод-WG путь — `WgLeg`, там
        // шов проведён). Зеркало one-shot `handshake()`-пути.
        let session = WireGuardSession::connect(spec, None).await?;
        Self::new(session, device, config)
    }

    /// Phase 1 (TX): drain the device ring into the session TX path.
    /// A device error ends the loop (the shutdown discipline); a send
    /// error is surfaced (counter + message) and the drain CONTINUES —
    /// the reference `RoutineReadFromTUN` logs and continues.
    pub fn pump_tx(&mut self) -> PumpOutcome {
        let mut moved = false;
        loop {
            match self.device.read_frame() {
                Ok(Some(frame)) => {
                    moved = true;
                    self.stats.tx_frames += 1;
                    self.stats.tx_bytes += frame.len() as u64;
                    if let Err(err) = self.session.send(&frame) {
                        self.stats.send_errors += 1;
                        self.stats.last_error = Some(err.to_string());
                    }
                }
                Ok(None) => return PumpOutcome::Moved(moved),
                Err(err) => return PumpOutcome::DeviceError(err),
            }
        }
    }

    /// Phase 2 (RX): bounded drain of the session RX path into the
    /// device. `recv` maps the socket idle to `None` (the configured
    /// read timeout) — the drain ends there. An over-MTU plaintext
    /// drops with the divergence-3 counter; a full ring rides the
    /// device drop counter; other device errors end the loop.
    pub fn pump_rx(&mut self) -> PumpOutcome {
        let mut moved = false;
        for _ in 0..self.config.rx_drain_cap {
            match self.session.recv() {
                Ok(Some(packet)) => {
                    moved = true;
                    match self.device.write_frame(&packet) {
                        Ok(FrameWrite::Written) => {
                            self.stats.rx_frames += 1;
                            self.stats.rx_bytes += packet.len() as u64;
                        }
                        Ok(FrameWrite::DroppedRingFull) => {
                            self.stats.dropped_ring_full += 1;
                        }
                        Err(TunError::FrameTooLarge { .. }) => {
                            self.stats.dropped_oversize += 1;
                        }
                        Err(err) => return PumpOutcome::DeviceError(err),
                    }
                }
                // Idle socket (timeout) or an unprocessable datagram:
                // the phase ends either way (the reference receiver
                // keeps its loop; the bridge re-enters it next
                // iteration).
                Ok(None) => break,
                Err(err) => {
                    // Divergence 5: counted, the phase ends (no spin).
                    self.stats.recv_errors += 1;
                    self.stats.last_error = Some(err.to_string());
                    break;
                }
            }
        }
        PumpOutcome::Moved(moved)
    }

    /// Phase 3 (tick grid): the session timer service + error
    /// surfacing, evaluated at most once per `tick_interval_ms` (the
    /// `tun_runtime` grid discipline).
    pub fn tick(&mut self, now: Instant) {
        if now.saturating_duration_since(self.last_tick) < self.config.tick_interval() {
            return;
        }
        self.last_tick = now;
        self.session.service(now);
        if let Some(err) = self.session.take_error() {
            self.stats.timer_errors += 1;
            self.stats.last_error = Some(err.to_string());
        }
    }

    /// One full iteration at the given instant (TX drain → RX drain →
    /// tick grid) — the testable unit of the loop. The returned outcome
    /// reports frame movement (the pause gating) or the device refusal.
    pub fn step(&mut self, now: Instant) -> PumpOutcome {
        match self.pump_tx() {
            PumpOutcome::Moved(tx_moved) => match self.pump_rx() {
                PumpOutcome::Moved(rx_moved) => {
                    self.tick(now);
                    PumpOutcome::Moved(tx_moved || rx_moved)
                }
                PumpOutcome::DeviceError(err) => PumpOutcome::DeviceError(err),
            },
            PumpOutcome::DeviceError(err) => PumpOutcome::DeviceError(err),
        }
    }

    /// The blocking loop (the `tun_runtime::run` discipline): stop
    /// check → iteration → empty-iteration pause → the shutdown pass
    /// (ONE residual TX/RX drain each — divergence 4 — the final timer
    /// service, the idempotent device close with the documented
    /// discard) → the stats snapshot.
    pub fn run<PAUSE: IdlePause>(&mut self, pause: &mut PAUSE, stop: &StopHandle) -> WgTunnelStats {
        loop {
            if stop.is_stopped() {
                self.stats.graceful = true;
                break;
            }
            self.stats.iterations += 1;
            match self.step(Instant::now()) {
                PumpOutcome::Moved(true) => {}
                // The empty-iteration pause (the device contract
                // leaves the wait to the caller).
                PumpOutcome::Moved(false) => pause.pause(),
                // A device error ends the loop; the error itself has
                // no consumer beyond the graceful flag (the loop is
                // ending; the device RAII closes anyway).
                PumpOutcome::DeviceError(_) => break,
            }
        }

        // ===== The shutdown discipline (divergence 4) =====
        let now = Instant::now();
        // Residual passes: the TX drain empties the ring by
        // construction; the RX drain is capped. Staged packets without
        // a keypair die with the session (the reference giving-up path
        // drops them too).
        let _ = self.pump_tx();
        let _ = self.pump_rx();
        self.session.service(now);
        if let Some(err) = self.session.take_error() {
            self.stats.timer_errors += 1;
            self.stats.last_error = Some(err.to_string());
        }
        // The device closes (idempotent; the result has no consumer on
        // the ending path — the documented discard, RAII parity).
        let _ = self.device.close();

        std::mem::take(&mut self.stats)
    }

    /// The final/interim stats snapshot.
    #[must_use]
    pub fn stats(&self) -> &WgTunnelStats {
        &self.stats
    }

    /// The bridge configuration (diagnostics; the composition reads
    /// the pause cadence from it — the A8.4 command precedent).
    #[must_use]
    pub fn config(&self) -> &WgTunnelConfig {
        &self.config
    }

    /// The session accessor (diagnostics; the composition may read
    /// `established`/`udp_window` for health surfaces).
    pub fn session_mut(&mut self) -> &mut WireGuardSession {
        &mut self.session
    }

    /// The device accessor (diagnostics; the composition may read the
    /// device name/MTU).
    pub fn device_mut(&mut self) -> &mut D {
        &mut self.device
    }
}

/// The threaded entry (the `tun_runtime::start` mirror): the production
/// composition spawns the loop on a dedicated thread named
/// `aeris-wg-tunnel`. Returns the join handle (the final snapshot rides
/// it) and the cancellation handle.
///
/// Spawn failure (resource exhaustion) panics with a fixed message —
/// the fail-visible discipline (no hidden error path on the startup).
pub fn start_wg<D>(mut tunnel: WgTunnel<D>) -> (JoinHandle<WgTunnelStats>, StopHandle)
where
    D: TunDevice + Send + 'static,
{
    let stop = StopHandle::new();
    let stop_for_loop = stop.clone();
    let handle = std::thread::Builder::new()
        .name("aeris-wg-tunnel".to_owned())
        .spawn(move || {
            let mut pause = SystemPause::new(tunnel.config.idle_sleep_ms);
            tunnel.run(&mut pause, &stop_for_loop)
        })
        .expect("the WG tunnel thread spawns (resource exhaustion)");
    (handle, stop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aeris_tun::FakeTunDevice;
    use aeris_wireguard::{AmneziaWGParams, WireGuardProxyConfig};
    use boringtun::noise::TunnResult;
    use std::net::{SocketAddr, UdpSocket};

    // ------------------------------------------------------------------
    // Fixtures (the runtime-test conventions: deterministic doubles + a
    // real loopback server peer; synthetic instants drive the tick grid)
    // ------------------------------------------------------------------

    /// A deterministic 32-byte key fixture (any bytes form a valid
    /// X25519 secret — clamping happens inside the curve code; the
    /// session tests use random material, the bridge tests pin bytes so
    /// the fixture is reproducible). The seed keeps client/server apart.
    fn keypair_fixture(seed: u8) -> ([u8; 32], [u8; 32]) {
        let mut secret = [0u8; 32];
        for (i, byte) in secret.iter_mut().enumerate() {
            *byte = i as u8 ^ seed;
        }
        let public =
            boringtun::x25519::PublicKey::from(&boringtun::x25519::StaticSecret::from(secret));
        (secret, public.to_bytes())
    }

    fn b64(bytes: &[u8; 32]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    /// A minimal valid IPv4 packet (40 bytes — the session fixture
    /// mirror).
    fn minimal_ipv4() -> Vec<u8> {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[8] = 0x40;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[127, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[127, 0, 0, 1]);
        pkt
    }

    /// The raw boringtun server peer over loopback UDP (the session
    /// test fixture mirror — no obfuscation: default params keep the
    /// wire byte-identical).
    struct ServerPeer {
        tunn: boringtun::noise::Tunn,
        socket: UdpSocket,
        client_addr: SocketAddr,
    }

    impl ServerPeer {
        /// Answer the pending initiation (response out).
        fn answer_initiation(&mut self) {
            let mut buf = [0u8; 2048];
            let n = self.socket.recv(&mut buf).expect("server recv initiation");
            let mut resp = [0u8; 2048];
            match self.tunn.decapsulate(None, &buf[..n], &mut resp) {
                TunnResult::WriteToNetwork(w) => {
                    self.socket.send_to(w, self.client_addr).unwrap();
                }
                other => panic!("server did not answer: {other:?}"),
            }
        }

        /// Receive the flushed data packet (asserting the round trip),
        /// then echo the same plaintext back as a tunnel packet.
        fn exchange_data(&mut self, expect: &[u8]) {
            let mut buf = [0u8; 2048];
            let n = self.socket.recv(&mut buf).expect("server recv data");
            let mut dec = [0u8; 2048];
            match self.tunn.decapsulate(None, &buf[..n], &mut dec) {
                TunnResult::WriteToTunnelV4(plain, _src) => {
                    assert_eq!(plain, expect, "staged data round trip");
                }
                other => panic!("server saw no data: {other:?}"),
            }
            let mut enc = [0u8; 2048];
            match self.tunn.encapsulate(expect, &mut enc) {
                TunnResult::WriteToNetwork(w) => {
                    self.socket.send_to(w, self.client_addr).unwrap();
                }
                other => panic!("echo not formed: {other:?}"),
            }
        }
    }

    /// The full bridge fixture: FakeTunDevice + a real session over
    /// loopback UDP + the server peer.
    fn bridge_fixture(mtu: u32) -> (WgTunnel<FakeTunDevice>, ServerPeer) {
        let (client_priv, client_pub) = keypair_fixture(1);
        let (server_priv, server_pub) = keypair_fixture(2);
        let tunn = boringtun::noise::Tunn::new(
            boringtun::x25519::StaticSecret::from(server_priv),
            boringtun::x25519::PublicKey::from(client_pub),
            None,
            None,
            7,
            None,
        );
        let server_socket = UdpSocket::bind("127.0.0.1:0").expect("server bind");
        server_socket
            .set_read_timeout(Some(Duration::from_millis(200)))
            .ok();
        let client_socket = UdpSocket::bind("127.0.0.1:0").expect("client bind");
        let client_addr = client_socket.local_addr().expect("client addr");
        let server_addr = server_socket.local_addr().expect("server addr");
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
            amnezia: AmneziaWGParams::default(),
            dial: Default::default(),
            udp: false,
            remote_dns_resolve: false,
            dns: Vec::new(),
            refresh_server_ip_interval: None,
        };
        let session =
            WireGuardSession::with_socket(&spec, client_socket, server_addr).expect("session");
        let mut device = FakeTunDevice::new("aeris-wg0", mtu);
        device.start_session().expect("device session");
        let tunnel = WgTunnel::new(session, device, WgTunnelConfig::default()).expect("bridge");
        (
            tunnel,
            ServerPeer {
                tunn,
                socket: server_socket,
                client_addr,
            },
        )
    }

    /// The no-op pause (the shutdown-path tests).
    struct NoopPause;
    impl IdlePause for NoopPause {
        fn pause(&mut self) {}
    }

    /// The iteration gate (the tun_runtime test-double mirror): counts
    /// pauses; stops the loop at the budget.
    struct PauseGate {
        limit: usize,
        pauses: usize,
        stop: StopHandle,
    }

    impl PauseGate {
        fn new(limit: usize) -> Self {
            Self {
                limit,
                pauses: 0,
                stop: StopHandle::new(),
            }
        }
    }

    impl IdlePause for PauseGate {
        fn pause(&mut self) {
            self.pauses += 1;
            if self.pauses >= self.limit {
                self.stop.stop();
            }
        }
    }

    // ------------------------------------------------------------------
    // Data path
    // ------------------------------------------------------------------

    /// The full tunnel shape: device frame → initiation → response →
    /// established → staged flush → data → echo → device write-back.
    #[test]
    fn loopback_full_tunnel_data_path() {
        let (mut tunnel, mut peer) = bridge_fixture(WG_TUNNEL_DEFAULT_MTU);
        let base = Instant::now();
        let frame = minimal_ipv4();

        // Iteration 1: the frame stages + the initiation goes out.
        tunnel.device_mut().push_rx_frame(frame.clone());
        assert_eq!(tunnel.step(base), PumpOutcome::Moved(true));
        assert_eq!(tunnel.stats().tx_frames, 1);
        assert!(!tunnel.session_mut().established());

        // The server answers the initiation.
        peer.answer_initiation();

        // Iteration 2: response in → established → staged flush (data
        // out; SendKeepalive queues a keepalive only when nothing is
        // staged — send.go:89).
        tunnel.step(base);
        assert!(tunnel.session_mut().established());

        // The server sees the flushed data and echoes it.
        peer.exchange_data(&frame);

        // Iteration 3: the echo lands in the device.
        tunnel.step(base);
        assert_eq!(tunnel.device_mut().tx_log()[0], frame.as_slice());
        let stats = tunnel.stats();
        assert_eq!(stats.rx_frames, 1);
        assert_eq!(stats.rx_bytes, 40);
        assert_eq!(stats.dropped_oversize, 0);
        assert_eq!(stats.last_error, None);
    }

    /// The retransmit timer fires through the tick grid: a silent peer
    /// gets a FRESH initiation (force resend — session divergence 5),
    /// not a suppressed one.
    #[test]
    fn timer_tick_retransmits_initiation() {
        // `peer` stays immutable here: the test only reads its socket
        // (std `UdpSocket::recv` takes `&self`).
        let (mut tunnel, peer) = bridge_fixture(WG_TUNNEL_DEFAULT_MTU);
        let base = Instant::now();
        tunnel.device_mut().push_rx_frame(minimal_ipv4());
        tunnel.step(base);

        let mut buf = [0u8; 2048];
        let n1 = peer.socket.recv(&mut buf).expect("initiation 1");
        let first = buf[..n1].to_vec();

        // +6 s: the retransmit deadline (rekey PickOne 1..5 s + jitter
        // ≤333 ms) has passed; the throttle (rekeyMinTimeout = 5 s)
        // has equally passed.
        tunnel.step(base + Duration::from_secs(6));

        let n2 = peer.socket.recv(&mut buf).expect("initiation 2");
        assert_ne!(buf[..n2], first[..], "fresh initiation (force resend)");
    }

    /// After the handshake completes, the sendKeepalive timer (armed by
    /// the data-RX hook, 10 s default) fires through the tick grid.
    #[test]
    fn timer_tick_keepalive_after_established() {
        let (mut tunnel, mut peer) = bridge_fixture(WG_TUNNEL_DEFAULT_MTU);
        let base = Instant::now();
        let frame = minimal_ipv4();
        tunnel.device_mut().push_rx_frame(frame.clone());
        tunnel.step(base);
        peer.answer_initiation();
        tunnel.step(base);
        peer.exchange_data(&frame);
        // The data-RX hook armed sendKeepalive (10 s) at the session
        // clock; iteration 3 landed the echo.
        tunnel.step(base);

        // +60 s: the keepalive expires (zeroKeyMaterial at 540 s does
        // NOT; the retransmit timer was cancelled by handshakeComplete).
        tunnel.step(base + Duration::from_secs(60));

        let mut buf = [0u8; 2048];
        let n = peer
            .socket
            .recv(&mut buf)
            .expect("keepalive datagram after tick");
        assert!(n >= MIN_MESSAGE_SIZE_FOR_TEST, "keepalive wire shape");
    }

    /// The wire floor of a transport message (16 header + 16 tag —
    /// the obf-layer MinMessageSize mirror; a keepalive carries empty
    /// content inside the AEAD).
    const MIN_MESSAGE_SIZE_FOR_TEST: usize = 32;

    // ------------------------------------------------------------------
    // Device boundary + shutdown discipline
    // ------------------------------------------------------------------

    /// An over-MTU RX plaintext drops at the device boundary with the
    /// divergence-3 counter; the loop keeps running.
    #[test]
    fn oversize_rx_drops_with_counter() {
        let (mut tunnel, mut peer) = bridge_fixture(300);
        let base = Instant::now();
        let frame = minimal_ipv4();
        tunnel.device_mut().push_rx_frame(frame.clone());
        tunnel.step(base);
        peer.answer_initiation();
        tunnel.step(base); // established + the staged flush (data to server)

        // The server processes the flushed data FIRST — boringtun's
        // responder stores the initiation session without aligning
        // `current` (fork mod.rs: handle_handshake_init vs
        // handle_data's set_current_session), and `encapsulate` rides
        // `current`. Processing the data aligns the slot (the same
        // shape loopback_full_tunnel rides); the fixture then sends
        // an over-MTU packet instead of the echo.
        let mut buf = [0u8; 2048];
        let n = peer.socket.recv(&mut buf).expect("server recv data");
        let mut dec = [0u8; 2048];
        match peer.tunn.decapsulate(None, &buf[..n], &mut dec) {
            TunnResult::WriteToTunnelV4(plain, _src) => {
                assert_eq!(plain, frame.as_slice());
            }
            other => panic!("server saw no data: {other:?}"),
        }

        // A 500-byte valid IPv4 packet from the server (MTU 300).
        let mut big = vec![0u8; 500];
        big[0] = 0x45;
        big[2..4].copy_from_slice(&500u16.to_be_bytes());
        big[8] = 64;
        big[9] = 17;
        big[12..16].copy_from_slice(&[127, 0, 0, 1]);
        big[16..20].copy_from_slice(&[127, 0, 0, 1]);
        let mut enc = [0u8; 2048];
        match peer.tunn.encapsulate(&big, &mut enc) {
            TunnResult::WriteToNetwork(w) => {
                peer.socket.send_to(w, peer.client_addr).unwrap();
            }
            other => panic!("big packet not formed: {other:?}"),
        }

        tunnel.step(base);
        let stats = tunnel.stats();
        assert_eq!(stats.dropped_oversize, 1);
        assert_eq!(stats.rx_frames, 0);
        assert_eq!(stats.last_error, None);
        // The loop survived the boundary drop: the next iteration runs
        // clean (no error, counters stable).
        tunnel.step(base);
        let stats = tunnel.stats();
        assert_eq!(stats.dropped_oversize, 1);
        assert_eq!(stats.recv_errors, 0);
        assert_eq!(stats.last_error, None);
    }

    /// A pre-stopped loop still runs the shutdown residual drain: the
    /// staged frames reach the TX path, `graceful` records the stop.
    #[test]
    fn shutdown_residual_drain_and_graceful() {
        let (mut tunnel, _peer) = bridge_fixture(WG_TUNNEL_DEFAULT_MTU);
        tunnel.device_mut().push_rx_frame(minimal_ipv4());
        tunnel.device_mut().push_rx_frame(minimal_ipv4());
        let stop = StopHandle::new();
        stop.stop();
        let mut pause = NoopPause;
        let stats = tunnel.run(&mut pause, &stop);
        assert!(stats.graceful);
        assert_eq!(stats.iterations, 0, "stop before the first iteration");
        assert_eq!(stats.tx_frames, 2, "residual TX drain took both frames");
    }

    /// A device refusal (inactive session) ends the loop with
    /// `graceful = false` (the device-error exit mirror).
    #[test]
    fn run_exits_on_device_error() {
        // No server peer here: the device refusal ends the loop before
        // any wire traffic; only the client-side keys matter.
        let (client_priv, _) = keypair_fixture(1);
        let (_, server_pub) = keypair_fixture(2);
        let server_addr = {
            let s = UdpSocket::bind("127.0.0.1:0").unwrap();
            let a = s.local_addr().unwrap();
            drop(s);
            a
        };
        let client_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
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
            amnezia: AmneziaWGParams::default(),
            dial: Default::default(),
            udp: false,
            remote_dns_resolve: false,
            dns: Vec::new(),
            refresh_server_ip_interval: None,
        };
        let session =
            WireGuardSession::with_socket(&spec, client_socket, server_addr).expect("session");
        // NOTE: no start_session — the device refuses.
        let device = FakeTunDevice::new("aeris-wg0", WG_TUNNEL_DEFAULT_MTU);
        let mut tunnel = WgTunnel::new(session, device, WgTunnelConfig::default()).expect("bridge");
        let stop = StopHandle::new();
        let mut pause = NoopPause;
        let stats = tunnel.run(&mut pause, &stop);
        assert!(!stats.graceful, "the device error ended the loop");
        assert_eq!(stats.iterations, 1);
    }

    /// The full loop with the pause gate (the real clock + the loopback
    /// peer): the frame flows, the idle iterations gate, the budget
    /// stops the loop gracefully.
    #[test]
    fn run_pause_gate_full_loop() {
        // `peer` stays immutable: the server never answers (the test
        // asserts the initiation ARRIVAL only) and std socket reads
        // take `&self`.
        let (mut tunnel, peer) = bridge_fixture(WG_TUNNEL_DEFAULT_MTU);
        tunnel.device_mut().push_rx_frame(minimal_ipv4());
        let gate = PauseGate::new(3);
        let stop = gate.stop.clone();
        let mut gate = gate;
        let stats = tunnel.run(&mut gate, &stop);
        assert!(stats.graceful);
        assert!(stats.iterations >= 2);
        assert_eq!(stats.tx_frames, 1);
        // The initiation reached the peer.
        let mut buf = [0u8; 2048];
        peer.socket
            .set_read_timeout(Some(Duration::from_millis(500)))
            .ok();
        assert!(
            peer.socket.recv(&mut buf).is_ok(),
            "the initiation reached the peer"
        );
    }
}
