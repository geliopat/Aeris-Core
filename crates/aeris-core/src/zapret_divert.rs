//! WinDivert transport adapter (10g-3а, decisions D-g8..D-g13): the
//! concrete [`PacketTransport`] over the WinDivert boundary — the FFI
//! edge the 10g-2 bridge deferred to this slice (the bridge module
//! [`crate::zapret_outbound`] stays FFI-free; the adapter rides the
//! `aeris-windivert` crate — the aeris-wintun consumption precedent).
//!
//! Architecture (ARCHITECTURE:53; D-31; D-g3/D-06):
//! - ZAPRET-outbound captures at the NETWORK layer (parity
//!   darkmagic.c:1580 — `WinDivertOpen(filter, LAYER_NETWORK, prio,
//!   0)`); the filter string rides the domain builder
//!   (`aeris_dpi::windivert_filter::build_filter` — the composition
//!   side, 10g-3б/11).
//! - DIRECT-only by default (D-g3/D-06): the adapter never modifies
//!   the proxy transport — it only moves packets between the driver
//!   queue and the engine seam.
//!
//! Design decisions (subunit-local numbering; the journal «10g-3»
//! design section records them):
//!
//! D-g9 — TESTABILITY: the adapter is generic over the narrow
//! [`DivertPort`] trait (the `tun_runtime` generics precedent —
//! `ProxyDialer`/`TunDevice`): the tests drive a fake port (D-54
//! determinism), production rides [`WinDivertPort`] over the
//! `aeris-windivert` handle; the live gate rides the env pattern
//! (`AERIS_WINDIVERT_DLL` — the slice-10d precedent).
//!
//! D-g10 — OPEN parity: `LAYER_NETWORK`, flags [`HandleFlags::empty`]
//! (parity darkmagic.c:1580 — the reference passes 0); the priority
//! passes through unvalidated (the domain parser already bounds it —
//! `aeris_dpi::capture::parse_priority`, -30000..30000). The
//! concurrent-open dedup mutex (`Global\winws_windivert_mutex`,
//! darkmagic.c:1574-1588 — the driver-start race) is the SERVICE
//! level concern — slice 10g-6 (the plan's «сериализация
//! конкурентных открытий»); this adapter stays single-opener.
//!
//! D-g11 — RECV discipline: the synchronous `recv` of the pinned
//! boundary (the WinDivert surface carries NO receive-timeout param —
//! `Param::Time` is the QUEUE time, windivert.h:206/:320-322); the
//! stop responsiveness rides [`Shutdown::Recv`] (a pending/future
//! receive unblocks — the RAII teardown discipline of the runtime).
//! The error mapping parity darkmagic.c:1697-1739: `ERROR_NO_DATA`
//! (the shutdown class — parity `ESHUTDOWN`) → `Ok(None)`
//! (quiesced); `HandleClosed` → `Ok(None)`; the rest → honest `Err`
//! (the engine counts `recv_errors` — parity the `ENOBUFS`/`EIO`
//! classes). The overlapped+event slicing (the reference `tmax`
//! discipline — the timers during the blocking wait) is the runtime
//! cadence concern — 10g-3б (the tick-grid wiring decides it).
//!
//! D-g12 — SEND parity (the rawsend address build, darkmagic.c:
//! 1762-1794): a FRESH zeroed address — `Outbound=1`, the three
//! checksum-offload flags (`IP/TCP/UDPChecksum=1`), `IPv6` from the
//! family; `IfIdx=1`/`SubIfIdx=0` default («typically loopback» —
//! the seam carries no ifout: [`crate::zapret_outbound::DivertSink`]
//! ignores `_ifout`; an ifout-carrying seam extension is a separate
//! decision). The flag setters ride the `aeris-windivert` Address
//! extension (10g-3а).
//!
//! D-g13 — LOOP protection (ARCHITECTURE:53 — «тесты исключения
//! повторного перехвата/зацикливания»): (1) the FILTER level — the
//! `!impostor` prologue (aeris-dpi `DIVERT_PROLOG`, parity
//! nfqws.c:1731) keeps WinDivert-injected packets OUT of the capture;
//! (2) the RUNTIME level — defense-in-depth: a received impostor
//! packet is SKIPPED + counted (honest — AGENTS §2 no silent drops);
//! a consecutive-skip cap bounds the anomaly (the driver should never
//! deliver one through the `!impostor` filter).
//!
//! Interface spelling: [`PacketMeta`]`::if_in` resolves the capture
//! `IfIdx` through the injected name lookup (the composition default
//! [`system_if_name_lookup`] — the aeris-iphlpapi enumeration,
//! cached); `if_out` stays `None` (the Network-layer address carries
//! a SINGLE interface index — a documented divergence from the Linux
//! ifin/ifout pair).

use std::cell::RefCell;
use std::io;
use std::rc::Rc;

use aeris_dpi::dissect::IpAddrView;
use aeris_windivert::{
    Address, HandleFlags, Layer, Shutdown, WinDivertError, WinDivertHandle, WinDivertLibrary,
};

use crate::zapret_outbound::{PacketMeta, PacketTransport};

/// The Win32 code the shutdown discipline reports on a pending/future
/// receive after `Shutdown::Recv` (parity the `ESHUTDOWN` class —
/// darkmagic.c:1734-1736).
const ERROR_NO_DATA: u32 = windows_sys::Win32::Foundation::ERROR_NO_DATA;

/// The default injection interface index (parity darkmagic.c:1776-
/// 1781 — «1 - typically loopback»; the seam carries no ifout).
const DEFAULT_INJECT_IF_IDX: u32 = 1;

/// The consecutive impostor skip cap (D-g13 defense-in-depth — the
/// anomaly bound; the `!impostor` filter prologue must prevent the
/// delivery itself).
const IMPOSTOR_SKIP_CAP: usize = 16;

// ---------------------------------------------------------------------------
// the port abstraction (D-g9)
// ---------------------------------------------------------------------------

/// The capture port abstraction (D-g9): the adapter is generic over
/// it — the tests drive a fake (D-54 determinism), production rides
/// the WinDivert handle boundary. The surface mirrors the pinned
/// calls the adapter needs (open/recv/send/shutdown/close); the error
/// type is the boundary's own (honest win32 codes — D-35).
pub trait DivertPort {
    /// Open the capture with the filter string + the priority (D-g10
    /// — the layer/flags parity lives in the production impl).
    fn open(&mut self, filter: &str, priority: i16) -> Result<(), WinDivertError>;
    /// Receive one packet (the boundary's blocking contract;
    /// `Ok(None)` = the port reports quiescence).
    fn recv(&mut self, buf: &mut [u8]) -> Result<Option<(usize, Address)>, WinDivertError>;
    /// Inject one packet with the assembled address (D-g12).
    fn send(&mut self, packet: &[u8], addr: &Address) -> Result<usize, WinDivertError>;
    /// Graceful receive shutdown (the stop discipline — D-g11).
    fn shutdown_recv(&mut self) -> Result<(), WinDivertError>;
    /// Explicit close (the error-checked path; Drop is best-effort).
    fn close(&mut self) -> Result<(), WinDivertError>;
}

/// The production port: the WinDivert handle boundary (D-g10 —
/// `LAYER_NETWORK`, flags 0; the concurrent-open dedup mutex is the
/// 10g-6 service concern — this port stays single-opener).
pub struct WinDivertPort {
    library: WinDivertLibrary,
    handle: Option<WinDivertHandle>,
}

impl WinDivertPort {
    /// A new port over the loaded library (not opened yet).
    pub fn new(library: WinDivertLibrary) -> Self {
        Self {
            library,
            handle: None,
        }
    }
}

impl DivertPort for WinDivertPort {
    fn open(&mut self, filter: &str, priority: i16) -> Result<(), WinDivertError> {
        if self.handle.is_some() {
            return Err(WinDivertError::InvalidInput {
                field: "open",
                reason: "the port is already opened".to_owned(),
            });
        }
        // Parity darkmagic.c:1580 — the layer + the zero flags.
        self.handle =
            Some(
                self.library
                    .open(filter, Layer::Network, priority, HandleFlags::empty())?,
            );
        Ok(())
    }

    fn recv(&mut self, buf: &mut [u8]) -> Result<Option<(usize, Address)>, WinDivertError> {
        match self.handle.as_ref() {
            Some(handle) => handle.recv(buf).map(Some),
            None => Err(WinDivertError::HandleClosed),
        }
    }

    fn send(&mut self, packet: &[u8], addr: &Address) -> Result<usize, WinDivertError> {
        match self.handle.as_ref() {
            Some(handle) => handle.send(packet, addr),
            None => Err(WinDivertError::HandleClosed),
        }
    }

    fn shutdown_recv(&mut self) -> Result<(), WinDivertError> {
        match self.handle.as_ref() {
            Some(handle) => handle.shutdown(Shutdown::Recv),
            None => Err(WinDivertError::HandleClosed),
        }
    }

    fn close(&mut self) -> Result<(), WinDivertError> {
        match self.handle.as_mut() {
            // WinDivertHandle::close takes the inner slot — a second
            // close is a no-op by construction (the idempotency the
            // live gate verifies).
            Some(handle) => handle.close(),
            None => Ok(()),
        }
    }
}

// ---------------------------------------------------------------------------
// the adapter
// ---------------------------------------------------------------------------

/// The adapter diagnostics (D-g13 — honest counters, AGENTS §2 no
/// silent drops).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DivertAdapterStats {
    /// Impostor packets skipped (the defense-in-depth guard — the
    /// `!impostor` filter prologue must prevent the delivery itself).
    pub impostor_skipped: u64,
    /// Consecutive impostor skips exceeded the cap (the anomaly — the
    /// driver should never deliver an impostor through the prologue
    /// filter).
    pub impostor_anomalies: u64,
}

/// The interface name lookup: `IfIdx` → the interface spelling (the
/// composition injects it — the tests a static map, production
/// [`system_if_name_lookup`]).
pub type IfNameLookup = Rc<dyn Fn(u32) -> Option<String>>;

/// The WinDivert transport adapter (D-g8): the concrete
/// [`PacketTransport`] over the capture port — the engine seam the
/// 10g-2 bridge consumes via `Rc<RefCell<dyn PacketTransport>>`.
pub struct DivertAdapter<P: DivertPort> {
    port: P,
    if_names: IfNameLookup,
    stats: DivertAdapterStats,
}

impl DivertAdapter<WinDivertPort> {
    /// The production composition: the adapter over the WinDivert
    /// boundary with the system interface-name lookup. The open runs
    /// here (D-g10 parity) — a failed open leaves nothing behind.
    pub fn open_system(
        library: WinDivertLibrary,
        filter: &str,
        priority: i16,
    ) -> Result<Self, WinDivertError> {
        let mut port = WinDivertPort::new(library);
        port.open(filter, priority)?;
        Ok(Self {
            port,
            if_names: system_if_name_lookup(),
            stats: DivertAdapterStats::default(),
        })
    }
}

impl<P: DivertPort> DivertAdapter<P> {
    /// The generic composition (the tests inject the fake port + the
    /// static name map; the production path is [`DivertAdapter::open_system`]).
    pub fn new(port: P, if_names: IfNameLookup) -> Self {
        Self {
            port,
            if_names,
            stats: DivertAdapterStats::default(),
        }
    }

    /// Open the capture over the port (D-g10 — the filter string is
    /// the domain builder's product; the adapter passes it through).
    pub fn open(&mut self, filter: &str, priority: i16) -> Result<(), WinDivertError> {
        self.port.open(filter, priority)
    }

    /// The graceful receive shutdown (the stop discipline — D-g11:
    /// a pending/future receive unblocks with the shutdown class).
    pub fn shutdown_recv(&mut self) -> Result<(), WinDivertError> {
        self.port.shutdown_recv()
    }

    /// The explicit close (the error-checked path).
    pub fn close(&mut self) -> Result<(), WinDivertError> {
        self.port.close()
    }

    /// The cumulative diagnostics.
    #[must_use]
    pub fn stats(&self) -> &DivertAdapterStats {
        &self.stats
    }

    /// The `PacketMeta.if_in` spelling: the Network-layer `IfIdx`
    /// through the injected lookup (a documented divergence: the
    /// Windows address carries a SINGLE interface index — the Linux
    /// ifin/ifout pair has no Windows counterpart; `if_out` stays
    /// `None`).
    fn interface_spelling(&self, addr: &Address) -> Option<String> {
        if addr.layer() != Some(Layer::Network) {
            return None;
        }
        (self.if_names)(addr.network_if_idx())
    }
}

impl<P: DivertPort> PacketTransport for DivertAdapter<P> {
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<Option<PacketMeta>> {
        // D-g13 defense-in-depth: the impostor guard + the honest
        // error mapping (D-g11 — parity darkmagic.c:1697-1739).
        let mut skipped = 0usize;
        loop {
            match self.port.recv(buf) {
                Ok(Some((len, addr))) => {
                    if addr.impostor() {
                        self.stats.impostor_skipped += 1;
                        skipped += 1;
                        if skipped > IMPOSTOR_SKIP_CAP {
                            self.stats.impostor_anomalies += 1;
                            return Err(io::Error::other(format!(
                                "windivert recv anomaly: {skipped} consecutive impostor \
                                 packets (cap {IMPOSTOR_SKIP_CAP})"
                            )));
                        }
                        // The anomaly stays honest but bounded: the
                        // next receive rides the same call (a real
                        // packet may sit behind — the driver queue).
                        continue;
                    }
                    return Ok(Some(PacketMeta {
                        len,
                        if_in: self.interface_spelling(&addr),
                        if_out: None,
                    }));
                }
                Ok(None) => return Ok(None),
                Err(WinDivertError::HandleClosed) => return Ok(None),
                Err(WinDivertError::RecvFailed { code }) if code == ERROR_NO_DATA => {
                    // The shutdown discipline (parity the ESHUTDOWN
                    // class — darkmagic.c:1734-1736): a pending/
                    // future receive after Shutdown::Recv.
                    return Ok(None);
                }
                Err(err) => {
                    // Honest failure (the engine counts recv_errors —
                    // parity the ENOBUFS/EIO classes, darkmagic.c:
                    // 1731-1738).
                    return Err(io::Error::other(err));
                }
            }
        }
    }

    fn send(&mut self, dst: IpAddrView, data: &[u8]) -> io::Result<()> {
        // D-g12 — the rawsend address build (parity darkmagic.c:
        // 1762-1794): a fresh zeroed address + the parity constants.
        let mut addr = Address::zeroed();
        addr.set_network_if_idx(DEFAULT_INJECT_IF_IDX);
        addr.set_outbound(true);
        addr.set_ip_checksum_valid(true);
        addr.set_tcp_checksum_valid(true);
        addr.set_udp_checksum_valid(true);
        addr.set_ipv6(matches!(dst, IpAddrView::V6(_)));
        match self.port.send(data, &addr) {
            Ok(_) => Ok(()),
            Err(err) => Err(io::Error::other(err)),
        }
    }
}

/// The production interface-name lookup: the aeris-iphlpapi
/// enumeration (`GetAdaptersAddresses` — readable without admin),
/// cached on first use (the adapter-lifetime discipline — a rebuild
/// is the composition's decision; a stale spelling stays honest:
/// `None` on a lookup miss). An enumeration failure degrades to empty
/// spellings (the names are metadata — the capture itself rides the
/// indices).
pub fn system_if_name_lookup() -> IfNameLookup {
    let cache: Rc<RefCell<Vec<aeris_iphlpapi::AdapterInfo>>> = Rc::new(RefCell::new(Vec::new()));
    Rc::new(move |if_idx: u32| {
        let mut cache = cache.borrow_mut();
        if cache.is_empty() {
            *cache = aeris_iphlpapi::adapters().unwrap_or_default();
        }
        cache
            .iter()
            .find(|adapter| adapter.if_index == if_idx)
            .map(|adapter| adapter.name.clone())
    })
}

// ---------------------------------------------------------------------------
// tests (D-g9/D-54: the fake port — deterministic, no DLL, no driver)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// The fake port: scripted outcomes + captured sends (D-54).
    struct FakePort {
        opens: Vec<(String, i16)>,
        rx: VecDeque<Result<(usize, Address), WinDivertError>>,
        sends: Vec<(Vec<u8>, Address)>,
        send_result: Result<usize, WinDivertError>,
        shutdown_recv_calls: u32,
        close_calls: u32,
    }

    impl FakePort {
        fn new() -> Self {
            Self {
                opens: Vec::new(),
                rx: VecDeque::new(),
                sends: Vec::new(),
                send_result: Ok(0),
                shutdown_recv_calls: 0,
                close_calls: 0,
            }
        }

        fn push_packet(&mut self, len: usize, if_idx: u32) {
            let mut addr = Address::zeroed();
            addr.set_network_if_idx(if_idx);
            self.rx.push_back(Ok((len, addr)));
        }

        fn push_impostor(&mut self, len: usize) {
            let mut addr = Address::zeroed();
            addr.set_impostor(true);
            self.rx.push_back(Ok((len, addr)));
        }

        fn push_err(&mut self, err: WinDivertError) {
            self.rx.push_back(Err(err));
        }
    }

    impl DivertPort for FakePort {
        fn open(&mut self, filter: &str, priority: i16) -> Result<(), WinDivertError> {
            self.opens.push((filter.to_owned(), priority));
            Ok(())
        }

        fn recv(&mut self, buf: &mut [u8]) -> Result<Option<(usize, Address)>, WinDivertError> {
            // The fake honours the buffer contract (a packet fits the
            // scripted length — the buffer stays empty otherwise).
            assert!(!buf.is_empty());
            match self.rx.pop_front() {
                Some(Ok(packet)) => Ok(Some(packet)),
                Some(Err(err)) => Err(err),
                None => Ok(None),
            }
        }

        fn send(&mut self, packet: &[u8], addr: &Address) -> Result<usize, WinDivertError> {
            self.sends.push((packet.to_vec(), *addr));
            self.send_result.clone()
        }

        fn shutdown_recv(&mut self) -> Result<(), WinDivertError> {
            self.shutdown_recv_calls += 1;
            Ok(())
        }

        fn close(&mut self) -> Result<(), WinDivertError> {
            self.close_calls += 1;
            Ok(())
        }
    }

    /// The static name map (the tests inject it — D-54).
    fn static_lookup() -> IfNameLookup {
        Rc::new(|idx| match idx {
            7 => Some("Ethernet".to_owned()),
            _ => None,
        })
    }

    fn adapter() -> DivertAdapter<FakePort> {
        DivertAdapter::new(FakePort::new(), static_lookup())
    }

    #[test]
    fn open_passes_the_filter_and_priority_through() {
        let mut a = adapter();
        a.open("true", 10).expect("open");
        let port = &a.port;
        assert_eq!(port.opens, vec![("true".to_owned(), 10i16)]);
    }

    #[test]
    fn recv_maps_a_plain_packet_with_the_interface_spelling() {
        let mut a = adapter();
        a.port.push_packet(60, 7);
        let mut buf = vec![0u8; 128];
        let meta = a
            .recv(&mut buf)
            .expect("recv")
            .expect("a packet is scripted");
        assert_eq!(meta.len, 60);
        assert_eq!(meta.if_in.as_deref(), Some("Ethernet"));
        // The documented divergence: the single-index address carries
        // no ifout counterpart.
        assert_eq!(meta.if_out, None);
    }

    #[test]
    fn recv_unknown_interface_spelling_stays_none() {
        let mut a = adapter();
        a.port.push_packet(60, 99);
        let mut buf = vec![0u8; 128];
        let meta = a.recv(&mut buf).expect("recv").expect("packet");
        assert_eq!(meta.if_in, None);
    }

    #[test]
    fn recv_skips_impostor_defense_in_depth() {
        // D-g13: the impostor packet never reaches the engine — it
        // skips + counts (honest); the real packet behind it rides.
        let mut a = adapter();
        a.port.push_impostor(60);
        a.port.push_packet(60, 7);
        let mut buf = vec![0u8; 128];
        let meta = a.recv(&mut buf).expect("recv").expect("packet");
        assert_eq!(meta.len, 60);
        assert_eq!(a.stats().impostor_skipped, 1);
        assert_eq!(a.stats().impostor_anomalies, 0);
    }

    #[test]
    fn recv_impostor_cap_is_an_honest_anomaly() {
        // The cap bounds the consecutive skips (IMPOSTOR_SKIP_CAP);
        // the anomaly counts + the error stays honest.
        let mut a = adapter();
        for _ in 0..=IMPOSTOR_SKIP_CAP {
            a.port.push_impostor(60);
        }
        let mut buf = vec![0u8; 128];
        let err = a.recv(&mut buf).expect_err("the cap fires");
        assert!(err.to_string().contains("impostor"));
        assert_eq!(a.stats().impostor_skipped, IMPOSTOR_SKIP_CAP as u64 + 1);
        assert_eq!(a.stats().impostor_anomalies, 1);
    }

    #[test]
    fn recv_shutdown_classes_map_to_quiescence() {
        // Parity darkmagic.c:1734-1736: ERROR_NO_DATA (the shutdown
        // class) + HandleClosed → Ok(None) (quiesced — NOT errors).
        let mut a = adapter();
        a.port.push_err(WinDivertError::HandleClosed);
        let mut buf = vec![0u8; 128];
        assert!(a.recv(&mut buf).expect("quiesce").is_none());

        let mut b = adapter();
        b.port.push_err(WinDivertError::RecvFailed {
            code: ERROR_NO_DATA,
        });
        assert!(b.recv(&mut buf).expect("quiesce").is_none());
    }

    #[test]
    fn recv_other_errors_stay_honest() {
        // The ENOBUFS/EIO parity classes ride as errors (the engine
        // counts recv_errors — no silent drops).
        let mut a = adapter();
        a.port.push_err(WinDivertError::RecvFailed { code: 123 });
        let mut buf = vec![0u8; 128];
        assert!(a.recv(&mut buf).is_err());

        let mut b = adapter();
        b.port
            .push_err(WinDivertError::RecvBufferTooSmall { code: 122 });
        assert!(b.recv(&mut buf).is_err());
    }

    #[test]
    fn send_builds_the_rawsend_parity_address() {
        // D-g12 parity (darkmagic.c:1762-1794): the fresh zeroed
        // address + the parity constants.
        let mut a = adapter();
        let dst4 = IpAddrView::V4([198, 51, 100, 2]);
        a.send(dst4, b"packet").expect("send v4");
        let (data, addr) = a.port.sends.last().expect("a send").clone();
        assert_eq!(data, b"packet");
        assert!(addr.outbound());
        assert!(!addr.ipv6());
        assert!(addr.ip_checksum_valid());
        assert!(addr.tcp_checksum_valid());
        assert!(addr.udp_checksum_valid());
        assert_eq!(addr.network_if_idx(), DEFAULT_INJECT_IF_IDX);
        assert_eq!(addr.network_sub_if_idx(), 0);
        assert_eq!(addr.timestamp(), 0);
        // The family flag rides the address view.
        let dst6 = IpAddrView::V6([0u8; 16]);
        a.send(dst6, b"v6").expect("send v6");
        let (_, addr6) = a.port.sends.last().expect("a send").clone();
        assert!(addr6.ipv6());
    }

    #[test]
    fn send_failure_is_honest() {
        let mut a = adapter();
        a.port.send_result = Err(WinDivertError::SendFailed { code: 6 });
        let dst = IpAddrView::V4([198, 51, 100, 2]);
        assert!(a.send(dst, b"packet").is_err());
    }

    #[test]
    fn shutdown_and_close_pass_through() {
        let mut a = adapter();
        a.shutdown_recv().expect("shutdown");
        a.close().expect("close");
        assert_eq!(a.port.shutdown_recv_calls, 1);
        assert_eq!(a.port.close_calls, 1);
    }

    #[test]
    fn stats_start_zero() {
        let a = adapter();
        assert_eq!(
            a.stats(),
            &DivertAdapterStats {
                impostor_skipped: 0,
                impostor_anomalies: 0,
            }
        );
    }
}
