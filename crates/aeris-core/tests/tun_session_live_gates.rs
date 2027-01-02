#![cfg(windows)]
//! C.7d4c.3c live gates: the FULL runtime composition on real Windows
//! — the d4c.3a composition (`aeris_core::tun_session::compose_session`)
//! driven over the real drivers: the real Wintun adapter (start →
//! session → frames), the real interface configuration
//! (`IphlpapiInterfaceOps` — addresses/routes through `aeris-iphlpapi`),
//! the real WFP application (`WfpRuntimeSession` — engine lifecycle),
//! the real d4a loop (`tun_runtime::run` over the real device) and the
//! real flush (WFP teardown → interface reversal → adapter removal).
//!
//! Precedents: `wfp_runtime_live_gates.rs` (the d4c.2 probes + engine
//! lifecycle on the real host), `wintun_device_live_gates.rs` (the
//! real-adapter device seam), `killswitch_device_live_gates.rs` (the
//! A8.3 real-adapter composition shape).
//!
//! # Drain order (FACT D7-2 / D8-1)
//!
//! The `Adapter` Drop calls `WintunCloseAdapter`, which REMOVES the
//! adapter (pinned wintun.h contract). The flush (iface reversal)
//! needs the interface ALIVE — so the forwarder (the device owner)
//! rides the GATE scope and the loop closure borrows it: the adapter
//! removal is the LAST act (after `compose_session` returns), the
//! flush runs while the interface lives. This is the production
//! wiring shape the composition documents.
//!
//! # Honest traffic claim (D-36)
//!
//! "Real traffic" here = real adapter FFI in both directions: the
//! receive path runs through the real `WintunReceivePacket` (a fresh
//! adapter reads the explicit empty-ring state; IPv6 NDP/MLD noise
//! MAY ride — environment-dependent, recorded never asserted), and
//! the send path writes a real frame through `WintunSendPacket`
//! before the composition. A network peer is out of scope (the same
//! boundary as the d4c.2 gates — they did not run the loop at all).
//!
//! # Env gates (explicit skip, never panic/hang — D-35 fail-closed)
//!
//! - `AERIS_WFP_LIVE` — the engine administration precedent; without
//!   it the gates skip explicitly.
//! - `AERIS_WINTUN_DLL` — the official wintun.dll (UPSTREAM-LICENSES).
//!
//! Run manually on an elevated shell:
//! `$env:AERIS_WFP_LIVE = "1"; $env:AERIS_WINTUN_DLL = "C:\path\wintun.dll"; cargo test -p aeris-core --test tun_session_live_gates -- --nocapture`

use std::io;
use std::path::PathBuf;
use std::time::Duration;

use aeris_core::tun_runtime::{
    IdlePause, RuntimeConfig, StopHandle, SystemClock, run, spawn_watchdog,
};
use aeris_core::tun_session::{PhaseOutcome, compose_session};
use aeris_routing::{GroupKind, GroupSet, GroupSpec, RuleChain, RuleProviderSet};
use aeris_tun::{
    DeviceStartRequest, ForwardPolicy, Forwarder, InterfaceAddress, InterfaceConfigPlan,
    InterfaceRoute, IphlpapiInterfaceOps, KillSwitchMode, TcpTerminationProfile, TcpTerminator,
    TunDevice, TunWiring, UdpTerminator, WfpPlan, WfpPlanInput, WfpRuntimeSession, WintunTunDevice,
    resolve_tun_if_index,
};
use aeris_wintun::WintunLibrary;

/// Transport app identity for the plan (the wfp_runtime_live_gates
/// mirror — an arbitrary blob; in a dynamic session it matches
/// nothing).
static TRANSPORT_APP: [u8; 8] = [0xA5; 8];

/// Both env gates present, else `None` (explicit skip — the d4c.2
/// shape).
fn live_gates() -> Option<WintunLibrary> {
    if std::env::var_os("AERIS_WFP_LIVE").is_none() {
        eprintln!("skip: no AERIS_WFP_LIVE");
        return None;
    }
    let path = std::env::var_os("AERIS_WINTUN_DLL")?;
    let path = PathBuf::from(path);
    if !path.exists() {
        eprintln!(
            "skip: AERIS_WINTUN_DLL points at a missing file: {}",
            path.display()
        );
        return None;
    }
    match WintunLibrary::load_from(&path) {
        Ok(library) => Some(library),
        Err(err) => {
            eprintln!("skip: wintun.dll load failed: {err}");
            None
        }
    }
}

/// The minimal wiring (the tun_runtime test mirror — the forwarder
/// needs the derived addressing shape; the gate does not exercise
/// the routing decisions).
fn minimal_wiring() -> TunWiring {
    TunWiring {
        inet4_address: aeris_tun::Ipv4Cidr {
            addr: std::net::Ipv4Addr::new(198, 18, 0, 1),
            bits: 30,
        },
        inet6_addresses: Vec::new(),
        loopback_addresses: Vec::new(),
        route_addresses_v4: Vec::new(),
        route_addresses_v6: Vec::new(),
        route_exclude_addresses_v4: Vec::new(),
        route_exclude_addresses_v6: Vec::new(),
        route_exclude_action: aeris_tun::RouteExcludeAction::Drop,
        inet4_route_addresses: Vec::new(),
        inet4_route_exclude_addresses: Vec::new(),
        inet6_route_addresses: Vec::new(),
        inet6_route_exclude_addresses: Vec::new(),
    }
}

/// The empty rule chain (the tun_runtime test mirror).
fn empty_chain() -> RuleChain {
    RuleChain::compile(
        &[],
        &std::collections::BTreeMap::new(),
        &RuleProviderSet::new(),
    )
    .expect("empty chain compiles")
}

/// The never-called dialer (the fresh adapter carries no payloads;
/// the NDP noise — if any — never reaches the TCP/UDP bridge).
struct NeverDialer;

/// The never-used session product (both bridge roles; every call
/// refuses — the gate never routes a payload through it).
struct NeverSession;

impl aeris_core::tun_pipeline::TcpProxySession for NeverSession {
    fn write_payload(&mut self, _buf: &[u8]) -> io::Result<()> {
        Err(io::Error::other("the gate never routes payloads"))
    }
    fn read_response(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("the gate never routes payloads"))
    }
}

impl aeris_core::tun_pipeline::UdpProxySession for NeverSession {
    fn send_payload(&mut self, _buf: &[u8]) -> io::Result<()> {
        Err(io::Error::other("the gate never routes payloads"))
    }
    fn recv_response(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("the gate never routes payloads"))
    }
}

impl aeris_core::tun_pipeline::ProxyDialer for NeverDialer {
    type Tcp = NeverSession;
    type Udp = NeverSession;

    fn dial_tcp(
        &mut self,
        _proxy: &str,
        _target: &aeris_core::tun_pipeline::ProxyDialTarget,
        _dst_port: u16,
    ) -> io::Result<Self::Tcp> {
        Err(io::Error::other("the gate never routes payloads"))
    }
    fn dial_udp(
        &mut self,
        _proxy: &str,
        _target: &aeris_core::tun_pipeline::ProxyDialTarget,
        _dst_port: u16,
    ) -> io::Result<Self::Udp> {
        Err(io::Error::other("the gate never routes payloads"))
    }
}

/// The never-called DIRECT leg dialer (11-3a): the gate never routes
/// payloads through ANY leg (the fresh adapter carries no flows; the
/// NDP noise — if any — never reaches the bridge).
struct NeverDirectDialer;

impl aeris_core::direct_leg::DirectTcpSession for NeverSession {
    fn write_payload(&mut self, _buf: &[u8]) -> io::Result<()> {
        Err(io::Error::other("the gate never routes payloads"))
    }
    fn read_response(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("the gate never routes payloads"))
    }
}

impl aeris_core::direct_leg::DirectUdpSession for NeverSession {
    fn send_payload(&mut self, _buf: &[u8]) -> io::Result<()> {
        Err(io::Error::other("the gate never routes payloads"))
    }
    fn recv_response(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("the gate never routes payloads"))
    }
}

impl aeris_core::direct_leg::DirectDialer for NeverDirectDialer {
    type Tcp = NeverSession;
    type Udp = NeverSession;

    fn connect_tcp(&mut self, _dst_ip: std::net::IpAddr, _dst_port: u16) -> io::Result<Self::Tcp> {
        Err(io::Error::other("the gate never routes payloads"))
    }
    fn connect_udp(&mut self, _dst_ip: std::net::IpAddr, _dst_port: u16) -> io::Result<Self::Udp> {
        Err(io::Error::other("the gate never routes payloads"))
    }
}

/// The bounded pause: the empty-ring iterations stop the loop after
/// the bound (the PauseGate mirror — the gate owns the iteration
/// budget).
struct BoundedPause {
    remaining: usize,
    stop: StopHandle,
}

impl IdlePause for BoundedPause {
    fn pause(&mut self) {
        self.remaining = self.remaining.saturating_sub(1);
        if self.remaining == 0 {
            self.stop.stop();
        }
    }
}

/// The FULL composition on the real host: device start → interface
/// configuration → WFP application → the d4a loop over the real
/// adapter → the flush in the contract order → the adapter removal
/// LAST. Every phase asserts its real outcome (the typed report +
/// the direct device facts).
// J (P3-C C.7d4c.3c): the whole path needs the official wintun.dll +
// admin rights — this gate self-skips otherwise.
#[test]
fn full_composition_on_real_host() {
    let Some(library) = live_gates() else { return };

    // (0) The real adapter: the pid-scoped name avoids collisions.
    let name = format!("AerisSessGate{}", std::process::id());
    let request = DeviceStartRequest {
        device: name.clone(),
        occupied_names: Vec::new(),
        ring_capacity: Some(aeris_tun::DEFAULT_RING_CAPACITY),
    };
    let mut device = match WintunTunDevice::start(&library, &request, 1500) {
        Ok(device) => device,
        // Without admin rights / driver the retry policy exhausts
        // into the typed error; the gate skips explicitly (D-35).
        Err(aeris_tun::TunError::RetryExhausted { attempts, .. }) => {
            eprintln!(
                "skip: the device start exhausted after {attempts} attempts (no driver/admin)"
            );
            return;
        }
        Err(other) => panic!("unexpected device start error: {other}"),
    };

    // The real interface index (the d4c.2 probe on the started adapter).
    let if_index = resolve_tun_if_index(&name)
        .expect("enumeration succeeded")
        .expect("the started adapter resolves");
    eprintln!("the started adapter resolved to index {if_index}");

    // The real send-path traffic BEFORE the composition: a minimal
    // frame rides the real WintunSendPacket (the wintun_device_live_gates
    // precedent — the fresh ring accepts it).
    {
        let outcome = device
            .write_frame(&[0x45u8; 20])
            .expect("the fresh ring accepts a small frame");
        eprintln!("the pre-composition write outcome: {outcome:?}");
    }

    // The forwarder owns the device — the GATE scope (the drain order:
    // the adapter removal is the LAST act, after the flush).
    let mut forwarder = Forwarder::new(device, ForwardPolicy::default(), minimal_wiring());

    // (1) The interface plan: an on-link address + a documentation
    // route (TEST-NET-3 — never hijacks real traffic on a shared
    // host; the teardown removes both).
    let iface_plan = InterfaceConfigPlan {
        if_index,
        addresses: vec![InterfaceAddress {
            addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 77, 0, 1)),
            prefix_len: 24,
        }],
        routes: vec![InterfaceRoute {
            dest: std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 0)),
            prefix_len: 24,
            next_hop: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 77, 0, 2)),
            metric: 25,
        }],
        dns: vec![],
        nlmtu: None,
    };

    // (2) The firewall plan: strict mode over the real index (the
    // d4c.2 probe-plan shape).
    let wfp_plan = WfpPlan::build(&WfpPlanInput {
        mode: KillSwitchMode::Strict,
        tun_if_index: if_index,
        has_v6: false,
        transport_app_id: &TRANSPORT_APP,
        excluded_app_ids: &[],
        strict_wfp: false,
    });
    let mut wfp_session = WfpRuntimeSession::new("AerisSessionGate");

    // (3) The loop furniture: the terminator over the production
    // clock, the pipeline over the empty chain, the bounded pause.
    // D-71 срез 2: the UDP terminator rides the production clock
    // family too (единый путь — UDP плоскостнезависим).
    let mut terminator = TcpTerminator::new(
        aeris_tun::RandomIss,
        TcpTerminationProfile::default(),
        SystemClock::new(),
        aeris_tun::RandomIss,
    );
    let mut udp = UdpTerminator::new(SystemClock::new());
    let mut pipeline = aeris_core::tun_pipeline::Pipeline::new(
        empty_chain(),
        GroupSet::compile(&[GroupSpec::new(
            "unused-group",
            GroupKind::Select,
            vec!["member-a".to_owned()],
        )])
        .expect("groups compile"),
        NeverDialer,
        NeverDirectDialer,
    );
    let stop = StopHandle::new();
    let mut pause = BoundedPause {
        remaining: 3,
        stop: stop.clone(),
    };
    let config = RuntimeConfig::default();

    // The production scheduler (the real retry delays sleep).
    let mut scheduler = |delay: Duration| std::thread::sleep(delay);

    // (4) The composition: phases (a) → (б) → (в) → (г); the loop
    // closure borrows the forwarder (the device outlives the flush).
    let report = compose_session(
        &mut IphlpapiInterfaceOps,
        &iface_plan,
        Some(&mut wfp_session),
        Some(&wfp_plan),
        &mut scheduler,
        || {
            let stats = run(
                &mut forwarder,
                &mut terminator,
                &mut udp,
                &mut pipeline,
                &mut pause,
                &config,
                &stop,
                None,
                None,
            );
            // The honest traffic record (D-36): the iteration count
            // and the frames read are environment-dependent (the NDP
            // noise may ride) — recorded, never asserted.
            eprintln!(
                "the loop ran: iterations={} frames_read={} replies_written={}",
                stats.iterations, stats.frames_read, stats.replies_written
            );
        },
    );

    // (5) The typed report: every phase ran and succeeded on the real
    // host (the elevation granted the driver calls).
    eprintln!("the composition report: {report:?}");
    assert_eq!(report.iface_apply, PhaseOutcome::Ok, "phase (a) applied");
    assert_eq!(
        report.firewall_apply,
        PhaseOutcome::Ok,
        "phase (б) applied: {:?}",
        report.firewall_apply_error
    );
    assert!(report.loop_ran, "phase (в) ran the loop");
    assert_eq!(
        report.firewall_teardown,
        PhaseOutcome::Ok,
        "phase (г) WFP teardown: {:?}",
        report.firewall_teardown_error
    );
    assert_eq!(
        report.iface_teardown,
        PhaseOutcome::Ok,
        "phase (г) interface reversal: {:?}",
        report.iface_teardown_error
    );
    assert!(report.succeeded(), "the full composition succeeded");

    // The watchdog shape rides the same handle vocabulary (the stop
    // is idempotent — the loop already exited; the watchdog fires
    // into a finished session without effect).
    let watchdog = spawn_watchdog(&stop, Duration::from_millis(10));
    watchdog.join().expect("the watchdog thread completes");
    assert!(stop.is_stopped());

    // (6) The adapter removal LAST (the forwarder drop closes the
    // session handle + removes the adapter — the pinned wintun.h
    // contract; FACT D8-1). The flush already ran while the interface
    // lived.
    drop(forwarder);
    eprintln!("the full composition lifecycle completed");
}
