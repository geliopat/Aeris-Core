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
//! D-g11 — RECV discipline: the SYNCHRONOUS boundary surface carries
//! NO receive-timeout param (`Param::Time` is the QUEUE time,
//! windivert.h:206/:320-322) — the cadence rides the OVERLAPPED
//! slicing (10g-3б-1, D-g19): the boundary `recv_sliced` waits the
//! slice on the per-call event (the winpipe precedent), on expiry
//! cancels + reaps (no operation outlives the call; the driver queue
//! keeps the packet). The ADAPTER computes the effective slice from
//! the engine's timer budget (0 → the fixed 50 ms cap, parity
//! darkmagic.c:1709-1710; >0 → min(budget, 50), parity :1706) — the
//! slice granularity IS the runtime stop cadence (D-g21).
//! [`Shutdown::Recv`] stays the teardown companion (a pending/future
//! receive unblocks — the RAII discipline of the runtime).
//! The error mapping parity darkmagic.c:1697-1739 + nfqws.c:976-994:
//! `ERROR_NO_DATA` (the shutdown class — parity `ESHUTDOWN`) →
//! [`RecvOutcome::Quiesced`]; `HandleClosed` → `Quiesced`;
//! `ERROR_INSUFFICIENT_BUFFER` (the `ENOBUFS` class — parity
//! nfqws.c:976-980 «ignoring too large packet») → skip + continue
//! the receive loop (a counted anomaly class, AGENTS §2); the rest →
//! honest `Err` (the engine counts `recv_errors` — the `EIO` class).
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
//! (2) the RUNTIME level — defense-in-depth (D-g18 parity fix): a
//! received impostor packet is RE-INJECTED with its capture address
//! (parity nfqws.c:1022-1026 — the reference hands it `VERDICT_PASS`
//! and re-injects at :1037; the earlier «skip» reading dropped the
//! packet); a consecutive-pass cap bounds the anomaly (a re-injected
//! impostor keeps the flag — the prologue filter keeps it out of the
//! re-capture, so no loop; the cap is the honest anomaly surface).
//!
//! D-g17 — VERDICT re-injection (the bridge seam extension): the
//! adapter stores the capture address at recv time and
//! [`PacketTransport::reinject`] round-trips it byte-exact (parity
//! nfqws.c:1037/:1042 — `windivert_send(packet, len, wa+n)`); the
//! fresh-address build (D-g12) stays the Lua `rawsend()` path
//! ([`PacketTransport::send`]).
//!
//! Interface spelling (D-g18 parity fix): the reference spells the
//! capture interface NUMERICALLY — `"%u.%u"` (IfIdx.SubIfIdx,
//! nfqws.c:1019-1020) — and maps it by direction (:1031):
//! `ifin = Outbound ? "" : ifname`, `ifout = Outbound ? ifname : ""`.
//! The earlier FriendlyName resolution (aeris-iphlpapi) diverged
//! from the parity and is REMOVED (the engine consumes the spelling
//! — the ipcache keys / the reverse-direction gate, desync.rs:1110);
//! the single-index Windows address carries the pair through the
//! direction mapping (a documented divergence from the Linux ifin/
//! ifout semantics stays — the pair is direction-derived, not
//! interface-derived).

use std::io;
use std::time::Duration;

use aeris_dpi::dissect::IpAddrView;
use aeris_windivert::{
    Address, HandleFlags, Layer, Shutdown, SliceOutcome, WinDivertError, WinDivertHandle,
    WinDivertLibrary,
};

use crate::zapret_outbound::{PacketMeta, PacketTransport, RecvOutcome};

/// The Win32 code the shutdown discipline reports on a pending/future
/// receive after `Shutdown::Recv` (parity the `ESHUTDOWN` class —
/// darkmagic.c:1734-1736).
const ERROR_NO_DATA: u32 = windows_sys::Win32::Foundation::ERROR_NO_DATA;

/// The loopback injection interface index — the reference EMPTY-ifout
/// branch (parity darkmagic.c:1776-1781 — «1 - typically loopback»;
/// the seam carried no ifout until D3). D3: a present ifout spelling
/// rides the dynamic branch (:1768-1775 — `sscanf "%u.%u"` →
/// IfIdx.SubIfIdx); this constant stays the fallback.
const DEFAULT_INJECT_IF_IDX: u32 = 1;

/// The consecutive impostor re-injection cap (D-g13 defense-in-depth —
/// the anomaly bound; the `!impostor` filter prologue must prevent the
/// delivery itself).
const IMPOSTOR_PASS_CAP: usize = 16;

/// The recv slice cap (10g-3б-1 — D-g19 parity darkmagic.c:1706/:1710:
/// `twait = tmax>50 ? 50 : tmax` with the timers, the FIXED `twait =
/// 50` without them — the wait never exceeds 50 ms, so the runtime
/// stop cadence rides the slice granularity).
const SLICE_CAP_MS: u64 = 50;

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
    /// Receive one packet within the slice budget (10g-3б-1 — D-g19:
    /// the sliced overlapped discipline; the adapter computes the
    /// effective slice from the engine's timer budget — the port
    /// mirrors the boundary call). `Ok(SliceOutcome::Expired)` = the
    /// slice elapsed with no packet (the pending receive was
    /// cancelled + reaped — the driver queue keeps it).
    fn recv(&mut self, buf: &mut [u8], slice: Duration) -> Result<SliceOutcome, WinDivertError>;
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

    fn recv(&mut self, buf: &mut [u8], slice: Duration) -> Result<SliceOutcome, WinDivertError> {
        match self.handle.as_ref() {
            // 10g-3б-1 (D-g19): the sliced overlapped receive — the
            // boundary owns the event/OVERLAPPED discipline per call.
            Some(handle) => handle.recv_sliced(buf, slice),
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

/// The adapter diagnostics (D-g13/D-g18 — honest counters, AGENTS §2
/// no silent drops).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DivertAdapterStats {
    /// Impostor packets re-injected with their capture address (the
    /// parity verdict path — nfqws.c:1022-1026/:1037; the
    /// `!impostor` filter prologue must prevent the delivery itself).
    pub impostor_passed: u64,
    /// Consecutive impostor re-injections exceeded the cap (the
    /// anomaly — the driver should never deliver an impostor through
    /// the prologue filter).
    pub impostor_anomalies: u64,
    /// Oversized packets skipped on the `ENOBUFS` class (parity
    /// nfqws.c:976-980 — «ignoring too large packet»; the counted
    /// anomaly class).
    pub oversized_skipped: u64,
    /// Fresh-address injections that succeeded (the rawsend product —
    /// parity darkmagic.c:2066-2085 / rawsend :1762-1794). The
    /// drop-based desync strategies (multisplit/multidisorder/fake)
    /// DROP the original and carry the tampered bytes in THESE fresh
    /// packets — the engine's `packets_modified` stays 0 for them, so
    /// this counter is the honest signal that a desync actually fired
    /// (the live-gates verdict surface). The verdict-path re-injection
    /// (the capture address) rides `reinject`, NOT this counter.
    pub fragments_sent: u64,
}

/// The WinDivert transport adapter (D-g8): the concrete
/// [`PacketTransport`] over the capture port — the engine seam the
/// 10g-2 bridge consumes via `Rc<RefCell<dyn PacketTransport>>`.
pub struct DivertAdapter<P: DivertPort> {
    port: P,
    /// The capture address stored at recv time (D-g17 — the verdict
    /// re-injection round-trips it byte-exact; the step discipline
    /// ties `reinject` to the last `recv`).
    last_addr: Option<Address>,
    stats: DivertAdapterStats,
}

impl DivertAdapter<WinDivertPort> {
    /// The production composition: the adapter over the WinDivert
    /// boundary. The open runs here (D-g10 parity) — a failed open
    /// leaves nothing behind.
    pub fn open_system(
        library: WinDivertLibrary,
        filter: &str,
        priority: i16,
    ) -> Result<Self, WinDivertError> {
        let mut port = WinDivertPort::new(library);
        port.open(filter, priority)?;
        Ok(Self {
            port,
            last_addr: None,
            stats: DivertAdapterStats::default(),
        })
    }
}

impl<P: DivertPort> DivertAdapter<P> {
    /// The generic composition (the tests inject the fake port; the
    /// production path is [`DivertAdapter::open_system`]).
    pub fn new(port: P) -> Self {
        Self {
            port,
            last_addr: None,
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

    /// The `PacketMeta` interface spellings (D-g18 parity —
    /// nfqws.c:1019-1020/:1031): the NUMERIC `"{IfIdx}.{SubIfIdx}"`
    /// capture spelling, mapped by direction —
    /// `ifin = Outbound ? "" : ifname`, `ifout = Outbound ? ifname :
    /// ""`. The engine consumes the spelling (the ipcache keys / the
    /// reverse-direction gate — desync.rs:1110); the single-index
    /// Windows address carries the ifin/ifout PAIR through the
    /// direction mapping (a documented divergence from the Linux
    /// semantics: the pair is direction-derived, not
    /// interface-derived).
    fn interface_spellings(&self, addr: &Address) -> (Option<String>, Option<String>) {
        let numeric = format!("{}.{}", addr.network_if_idx(), addr.network_sub_if_idx());
        if addr.outbound() {
            (Some(String::new()), Some(numeric))
        } else {
            (Some(numeric), Some(String::new()))
        }
    }
}

impl<P: DivertPort> PacketTransport for DivertAdapter<P> {
    fn recv(&mut self, buf: &mut [u8], slice_budget_ms: u64) -> io::Result<RecvOutcome> {
        // 10g-3б-1 (D-g19): the slice rule — budget 0 (no timer
        // deadline; parity the FIXED `twait = 50`, darkmagic.c:1710)
        // → the fixed cap; budget > 0 → min(budget, 50) (parity
        // `twait = tmax>50 ? 50 : tmax`, :1706). The slice granularity
        // IS the runtime stop cadence (D-g21): the wait never exceeds
        // 50 ms, so the stop flag rides every expiry.
        let slice_ms = if slice_budget_ms == 0 {
            SLICE_CAP_MS
        } else {
            slice_budget_ms.min(SLICE_CAP_MS)
        };
        let slice = Duration::from_millis(slice_ms);
        // D-g13/D-g18: the impostor re-injection guard + the honest
        // error mapping (D-g11 — parity darkmagic.c:1697-1739 /
        // nfqws.c:976-994). Each loop iteration rides a FRESH slice
        // (the impostor re-injection and the ENOBUFS skip consume
        // their own wait; the cap bounds the flood).
        let mut consecutive_impostors = 0usize;
        loop {
            match self.port.recv(buf, slice) {
                Ok(SliceOutcome::Packet { len, address: addr }) => {
                    if addr.impostor() {
                        // parity nfqws.c:1022-1026/:1037: the
                        // impostor rides VERDICT_PASS — re-inject
                        // with the CAPTURE address (the earlier
                        // «skip» reading dropped the packet). The
                        // cap fires BEFORE the re-injection (a
                        // potential loop must not be fed); a
                        // re-injection failure stays honest (the
                        // engine counts recv_errors; the reference
                        // DLOG_ERRs and continues — the honest
                        // surface wins, AGENTS §2).
                        consecutive_impostors += 1;
                        if consecutive_impostors > IMPOSTOR_PASS_CAP {
                            self.stats.impostor_anomalies += 1;
                            return Err(io::Error::other(format!(
                                "windivert recv anomaly: {consecutive_impostors} consecutive \
                                 impostor packets (cap {IMPOSTOR_PASS_CAP})"
                            )));
                        }
                        self.port
                            .send(&buf[..len], &addr)
                            .map_err(io::Error::other)?;
                        self.stats.impostor_passed += 1;
                        // The anomaly stays honest but bounded: the
                        // next receive rides the same call (a real
                        // packet may sit behind — the driver queue).
                        continue;
                    }
                    // D-g17: store the capture address — the verdict
                    // re-injection round-trips it byte-exact.
                    self.last_addr = Some(addr);
                    let (if_in, if_out) = self.interface_spellings(&addr);
                    return Ok(RecvOutcome::Packet(PacketMeta { len, if_in, if_out }));
                }
                Ok(SliceOutcome::Expired) => {
                    // The slice expired with no packet: the runtime
                    // re-steps (the timer points re-run ≈ parity the
                    // reference TimerPoolRun at the slice expiry,
                    // darkmagic.c:1715-1720).
                    return Ok(RecvOutcome::SliceExpired);
                }
                Err(WinDivertError::HandleClosed) => return Ok(RecvOutcome::Quiesced),
                Err(WinDivertError::RecvFailed { code }) if code == ERROR_NO_DATA => {
                    // The shutdown discipline (parity the ESHUTDOWN
                    // class — darkmagic.c:1734-1736): a pending/
                    // future receive after Shutdown::Recv.
                    return Ok(RecvOutcome::Quiesced);
                }
                Err(WinDivertError::RecvBufferTooSmall { .. }) => {
                    // parity nfqws.c:976-980 (the ENOBUFS class):
                    // «ignoring too large packet» — skip + continue
                    // (the counted anomaly class, AGENTS §2).
                    self.stats.oversized_skipped += 1;
                    continue;
                }
                Err(err) => {
                    // Honest failure (the engine counts recv_errors —
                    // parity the EIO class, darkmagic.c:1737-1738).
                    return Err(io::Error::other(err));
                }
            }
        }
    }

    fn send(&mut self, dst: IpAddrView, ifout: Option<&str>, data: &[u8]) -> io::Result<()> {
        // D-g12 + D3 — the rawsend address build (parity darkmagic.c:
        // 1762-1794): a fresh zeroed address + the parity constants.
        // The injection interface rides the reference ifout spelling
        // (:1768-1781): the dynamic branch for a present spelling,
        // the loopback branch (IfIdx=1) for the empty/absent one.
        // Divergence (documented, fail-closed): the reference sscanf
        // tolerates leading space, a sign and trailing garbage; here
        // BOTH parts must parse as plain u32 ("15.0" yes;
        // "eth0"/"15"/"15.0x" no → the EINVAL class, parity
        // :1770-1774 → rawsend false).
        let mut addr = Address::zeroed();
        match ifout {
            Some(spelling) if !spelling.is_empty() => {
                let parsed = spelling.split_once('.').and_then(|(head, tail)| {
                    Some((head.parse::<u32>().ok()?, tail.parse::<u32>().ok()?))
                });
                match parsed {
                    Some((if_idx, sub_if_idx)) => {
                        addr.set_network_if_idx(if_idx);
                        addr.set_network_sub_if_idx(sub_if_idx);
                    }
                    None => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "rawsend ifout: malformed spelling (parity EINVAL, \
                             darkmagic.c:1770-1774)",
                        ));
                    }
                }
            }
            // parity :1776-1781: «1 - typically loopback».
            _ => {
                addr.set_network_if_idx(DEFAULT_INJECT_IF_IDX);
                addr.set_network_sub_if_idx(0);
            }
        }
        addr.set_outbound(true);
        addr.set_ip_checksum_valid(true);
        addr.set_tcp_checksum_valid(true);
        addr.set_udp_checksum_valid(true);
        addr.set_ipv6(matches!(dst, IpAddrView::V6(_)));
        match self.port.send(data, &addr) {
            // The honest rawsend signal (the drop-based desync
            // strategies carry the tampered bytes here — the engine's
            // `packets_modified` stays 0 for them).
            Ok(_) => {
                self.stats.fragments_sent += 1;
                Ok(())
            }
            Err(err) => Err(io::Error::other(err)),
        }
    }

    fn reinject(&mut self, data: &[u8]) -> io::Result<()> {
        // D-g17 — the verdict-path re-injection (parity nfqws.c:
        // 1037/:1042: `windivert_send(packet, len, wa+n)` — the
        // RECEIVED address round-trips byte-exact). The step
        // discipline ties the call to the last `recv` (recv →
        // process → verdict; no recv between).
        let addr = self.last_addr.ok_or_else(|| {
            io::Error::other("reinject without a preceding recv (step discipline)")
        })?;
        match self.port.send(data, &addr) {
            Ok(_) => Ok(()),
            Err(err) => Err(io::Error::other(err)),
        }
    }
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
        rx: VecDeque<Result<SliceOutcome, WinDivertError>>,
        /// The slices the adapter passed (D-g19 cap-rule assertions).
        slices: Vec<Duration>,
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
                slices: Vec::new(),
                sends: Vec::new(),
                send_result: Ok(0),
                shutdown_recv_calls: 0,
                close_calls: 0,
            }
        }

        fn push_packet(&mut self, len: usize, if_idx: u32) {
            let mut addr = Address::zeroed();
            addr.set_network_if_idx(if_idx);
            self.rx
                .push_back(Ok(SliceOutcome::Packet { len, address: addr }));
        }

        fn push_outbound_packet(&mut self, len: usize, if_idx: u32, sub_if_idx: u32) {
            let mut addr = Address::zeroed();
            addr.set_network_if_idx(if_idx);
            addr.set_network_sub_if_idx(sub_if_idx);
            addr.set_outbound(true);
            self.rx
                .push_back(Ok(SliceOutcome::Packet { len, address: addr }));
        }

        fn push_impostor(&mut self, len: usize) {
            let mut addr = Address::zeroed();
            addr.set_impostor(true);
            self.rx
                .push_back(Ok(SliceOutcome::Packet { len, address: addr }));
        }

        fn push_expired(&mut self) {
            self.rx.push_back(Ok(SliceOutcome::Expired));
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

        fn recv(
            &mut self,
            buf: &mut [u8],
            slice: Duration,
        ) -> Result<SliceOutcome, WinDivertError> {
            // The fake honours the buffer contract: the scripted
            // length fits the buffer; the bytes ride a fixed pattern
            // (the re-injection paths read `&buf[..len]` — the
            // recorded sends must carry the payload, D-g17/D-g18).
            assert!(!buf.is_empty());
            self.slices.push(slice);
            match self.rx.pop_front() {
                Some(Ok(outcome)) => {
                    if let SliceOutcome::Packet { len, .. } = outcome {
                        let len = len.min(buf.len());
                        for slot in &mut buf[..len] {
                            *slot = 0xAA;
                        }
                    }
                    Ok(outcome)
                }
                Some(Err(err)) => Err(err),
                // An empty queue = the port keeps WAITING (the honest
                // fake: quiescence is an explicit event — shutdown/
                // close — never an empty queue).
                None => Ok(SliceOutcome::Expired),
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

    fn adapter() -> DivertAdapter<FakePort> {
        DivertAdapter::new(FakePort::new())
    }

    #[test]
    fn open_passes_the_filter_and_priority_through() {
        let mut a = adapter();
        a.open("true", 10).expect("open");
        let port = &a.port;
        assert_eq!(port.opens, vec![("true".to_owned(), 10i16)]);
    }

    #[test]
    fn recv_maps_a_plain_packet_with_the_numeric_spelling() {
        // D-g18 parity (nfqws.c:1019-1020/:1031): the NUMERIC
        // "{IfIdx}.{SubIfIdx}" spelling, direction-mapped — an
        // INBOUND packet: ifin = ifname, ifout = "".
        let mut a = adapter();
        a.port.push_packet(60, 7);
        let mut buf = vec![0u8; 128];
        let RecvOutcome::Packet(meta) = a.recv(&mut buf, 0).expect("recv") else {
            panic!("a packet is scripted");
        };
        assert_eq!(meta.len, 60);
        assert_eq!(meta.if_in.as_deref(), Some("7.0"));
        assert_eq!(meta.if_out.as_deref(), Some(""));
    }

    #[test]
    fn recv_outbound_direction_swaps_the_spelling() {
        // parity nfqws.c:1031: an OUTBOUND packet rides
        // ifin = "", ifout = ifname (the sub-index rides too).
        let mut a = adapter();
        a.port.push_outbound_packet(60, 7, 3);
        let mut buf = vec![0u8; 128];
        let RecvOutcome::Packet(meta) = a.recv(&mut buf, 0).expect("recv") else {
            panic!("a packet is scripted");
        };
        assert_eq!(meta.if_in.as_deref(), Some(""));
        assert_eq!(meta.if_out.as_deref(), Some("7.3"));
    }

    #[test]
    fn recv_reinjects_impostor_parity() {
        // D-g13/D-g18 parity (nfqws.c:1022-1026/:1037): the impostor
        // rides VERDICT_PASS — re-injected with the CAPTURE address;
        // the engine never sees it; the real packet behind rides.
        let mut a = adapter();
        a.port.push_impostor(60);
        a.port.push_packet(60, 7);
        let mut buf = vec![0u8; 128];
        let RecvOutcome::Packet(meta) = a.recv(&mut buf, 0).expect("recv") else {
            panic!("packet");
        };
        assert_eq!(meta.len, 60);
        assert_eq!(a.stats().impostor_passed, 1);
        assert_eq!(a.stats().impostor_anomalies, 0);
        // The re-injection rode the capture address (the impostor
        // flag round-trips — the prologue filter keeps it out of the
        // re-capture).
        let (data, addr) = a.port.sends.first().expect("a re-injection").clone();
        assert_eq!(data.len(), 60);
        assert!(addr.impostor());
    }

    #[test]
    fn recv_impostor_cap_is_an_honest_anomaly() {
        // The cap bounds the consecutive re-injections
        // (IMPOSTOR_PASS_CAP); the anomaly counts + the error stays
        // honest.
        let mut a = adapter();
        for _ in 0..=IMPOSTOR_PASS_CAP {
            a.port.push_impostor(60);
        }
        let mut buf = vec![0u8; 128];
        let err = a.recv(&mut buf, 0).expect_err("the cap fires");
        assert!(err.to_string().contains("impostor"));
        assert_eq!(a.stats().impostor_passed, IMPOSTOR_PASS_CAP as u64);
        assert_eq!(a.stats().impostor_anomalies, 1);
    }

    #[test]
    fn recv_shutdown_classes_map_to_quiescence() {
        // Parity darkmagic.c:1734-1736: ERROR_NO_DATA (the shutdown
        // class) + HandleClosed → Ok(None) (quiesced — NOT errors).
        let mut a = adapter();
        a.port.push_err(WinDivertError::HandleClosed);
        let mut buf = vec![0u8; 128];
        assert_eq!(a.recv(&mut buf, 0).expect("quiesce"), RecvOutcome::Quiesced);

        let mut b = adapter();
        b.port.push_err(WinDivertError::RecvFailed {
            code: ERROR_NO_DATA,
        });
        assert_eq!(b.recv(&mut buf, 0).expect("quiesce"), RecvOutcome::Quiesced);
    }

    #[test]
    fn recv_other_errors_stay_honest() {
        // The EIO parity class rides as an error (the engine counts
        // recv_errors — no silent drops, darkmagic.c:1737-1738).
        let mut a = adapter();
        a.port.push_err(WinDivertError::RecvFailed { code: 123 });
        let mut buf = vec![0u8; 128];
        assert!(a.recv(&mut buf, 0).is_err());
    }

    #[test]
    fn recv_oversized_packet_skips_and_continues() {
        // parity nfqws.c:976-980 (the ENOBUFS class): «ignoring too
        // large packet» — skip + continue (the counted anomaly
        // class); the real packet behind rides the same call.
        let mut a = adapter();
        a.port.push_err(WinDivertError::RecvBufferTooSmall {
            code: windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER,
        });
        a.port.push_packet(60, 7);
        let mut buf = vec![0u8; 128];
        let RecvOutcome::Packet(meta) = a.recv(&mut buf, 0).expect("recv") else {
            panic!("packet");
        };
        assert_eq!(meta.len, 60);
        assert_eq!(a.stats().oversized_skipped, 1);
    }

    #[test]
    fn recv_slice_budget_cap_rules() {
        // 10g-3б-1 (D-g19 parity darkmagic.c:1706/:1710): budget 0
        // (no timer deadline) → the FIXED 50 ms cap; budget > cap →
        // 50 ms; budget < cap → the budget itself.
        let mut a = adapter();
        a.port.push_expired();
        a.port.push_expired();
        a.port.push_expired();
        let mut buf = vec![0u8; 128];
        assert_eq!(
            a.recv(&mut buf, 0).expect("recv"),
            RecvOutcome::SliceExpired
        );
        assert_eq!(
            a.recv(&mut buf, 10).expect("recv"),
            RecvOutcome::SliceExpired
        );
        assert_eq!(
            a.recv(&mut buf, 100).expect("recv"),
            RecvOutcome::SliceExpired
        );
        assert_eq!(
            a.port.slices,
            vec![
                Duration::from_millis(50),
                Duration::from_millis(10),
                Duration::from_millis(50),
            ]
        );
    }

    #[test]
    fn recv_expired_maps_to_slice_expired() {
        // The slice expiry rides the re-step discipline (the runtime
        // re-steps — the timer points re-run ≈ parity the reference
        // TimerPoolRun at the expiry, darkmagic.c:1715-1720).
        let mut a = adapter();
        a.port.push_expired();
        let mut buf = vec![0u8; 128];
        assert_eq!(
            a.recv(&mut buf, 50).expect("recv"),
            RecvOutcome::SliceExpired
        );
        // The expiry does NOT touch the impostor/oversized counters.
        assert_eq!(a.stats(), &DivertAdapterStats::default());
    }

    #[test]
    fn send_builds_the_rawsend_parity_address() {
        // D-g12 parity (darkmagic.c:1762-1794): the fresh zeroed
        // address + the parity constants.
        let mut a = adapter();
        let dst4 = IpAddrView::V4([198, 51, 100, 2]);
        a.send(dst4, None, b"packet").expect("send v4");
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
        a.send(dst6, None, b"v6").expect("send v6");
        let (_, addr6) = a.port.sends.last().expect("a send").clone();
        assert!(addr6.ipv6());
    }

    #[test]
    fn send_failure_is_honest() {
        let mut a = adapter();
        a.port.send_result = Err(WinDivertError::SendFailed { code: 6 });
        let dst = IpAddrView::V4([198, 51, 100, 2]);
        assert!(a.send(dst, None, b"packet").is_err());
        // A failed fresh-address injection is NOT counted (the
        // counter is the honest SUCCESS signal).
        assert_eq!(a.stats().fragments_sent, 0);
    }

    #[test]
    fn fresh_address_injections_count_as_fragments() {
        // The drop-based desync strategies (multisplit/multidisorder/
        // fake) carry the tampered bytes in the fresh-address rawsend
        // packets while the engine's `packets_modified` stays 0 — this
        // counter is the honest signal that a desync fired.
        let mut a = adapter();
        let dst = IpAddrView::V4([198, 51, 100, 2]);
        a.send(dst, None, b"part1").expect("send 1");
        a.send(dst, None, b"part2").expect("send 2");
        assert_eq!(a.stats().fragments_sent, 2);
        // The verdict-path re-injection (the capture address) does NOT
        // ride the fragment counter.
        a.last_addr = Some(Address::zeroed());
        a.reinject(b"verdict").expect("reinject");
        assert_eq!(a.stats().fragments_sent, 2, "reinject stays out");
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
    fn reinject_round_trips_the_capture_address() {
        // D-g17 parity (nfqws.c:1037/:1042): the verdict re-injection
        // round-trips the RECEIVED address byte-exact (the IfIdx and
        // the direction flag survive; the bytes ride the verdict
        // buffer — here the re-injection payload).
        let mut a = adapter();
        a.port.push_outbound_packet(60, 7, 3);
        let mut buf = vec![0u8; 128];
        let RecvOutcome::Packet(meta) = a.recv(&mut buf, 0).expect("recv") else {
            panic!("packet");
        };
        assert_eq!(meta.len, 60);
        a.reinject(b"modified").expect("reinject");
        let (data, addr) = a.port.sends.last().expect("a re-injection").clone();
        assert_eq!(data, b"modified");
        assert_eq!(addr.network_if_idx(), 7);
        assert_eq!(addr.network_sub_if_idx(), 3);
        assert!(addr.outbound());
        // The rawsend path (send) stays the FRESH-address build —
        // the two injection paths never cross (D-g12 vs D-g17).
        a.send(IpAddrView::V4([198, 51, 100, 2]), None, b"fresh")
            .expect("send");
        let (_, addr2) = a.port.sends.last().expect("a send").clone();
        assert_eq!(addr2.network_if_idx(), DEFAULT_INJECT_IF_IDX);
        assert!(!addr2.impostor());
    }

    #[test]
    fn send_ifout_spelling_drives_the_injection_interface() {
        // D3 parity (darkmagic.c:1768-1781): the reference ifout
        // spelling decides the injection interface — the dynamic
        // branch for a present spelling, the loopback branch for the
        // empty/absent one; a malformed spelling is the EINVAL class
        // (the honest error → rawsend false at the sink level).
        let mut a = adapter();
        let dst = IpAddrView::V4([198, 51, 100, 2]);
        // the dynamic branch: "IfIdx.SubIfIdx"
        a.send(dst, Some("15.0"), b"dyn").expect("send 15.0");
        let (_, addr) = a.port.sends.last().expect("a send").clone();
        assert_eq!(addr.network_if_idx(), 15);
        assert_eq!(addr.network_sub_if_idx(), 0);
        a.send(dst, Some("7.3"), b"dyn2").expect("send 7.3");
        let (_, addr) = a.port.sends.last().expect("a send").clone();
        assert_eq!(addr.network_if_idx(), 7);
        assert_eq!(addr.network_sub_if_idx(), 3);
        // the loopback branch: empty + absent
        a.send(dst, Some(""), b"empty").expect("send empty");
        let (_, addr) = a.port.sends.last().expect("a send").clone();
        assert_eq!(addr.network_if_idx(), DEFAULT_INJECT_IF_IDX);
        assert_eq!(addr.network_sub_if_idx(), 0);
        // the malformed class: no dot / non-numeric (parity EINVAL;
        // the documented fail-closed divergence: trailing garbage is
        // rejected too, the reference sscanf would tolerate it)
        assert!(a.send(dst, Some("eth0"), b"bad").is_err());
        assert!(a.send(dst, Some("15"), b"bad").is_err());
        assert!(a.send(dst, Some("a.b"), b"bad").is_err());
        assert!(a.send(dst, Some("15.0x"), b"bad").is_err());
        // the failures are NOT counted (the honest SUCCESS signal)
        assert_eq!(a.stats().fragments_sent, 3);
    }

    #[test]
    fn reinject_without_recv_is_honest() {
        // The step discipline ties reinject to the last recv — a
        // re-injection without one fails honestly.
        let mut a = adapter();
        let err = a.reinject(b"packet").expect_err("no capture address");
        assert!(err.to_string().contains("preceding recv"));
    }

    #[test]
    fn stats_start_zero() {
        let a = adapter();
        assert_eq!(
            a.stats(),
            &DivertAdapterStats {
                impostor_passed: 0,
                impostor_anomalies: 0,
                oversized_skipped: 0,
                fragments_sent: 0,
            }
        );
    }
}
