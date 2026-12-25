//! Windows Wintun device backend (C.7b).
//!
//! Thin policy executor over the domain rules ([`crate::device`]) on
//! top of the safe `aeris-wintun` FFI boundary: this module contains
//! NO unsafe code (the domain crate keeps `#![forbid(unsafe_code)]` —
//! every raw Win32/Wintun call is confined to the boundary crate,
//! C.2a precedent).
//!
//! Start contract (journal facts, clean-room):
//! 1. resolve the device name (explicit reuse intent, or AVTO scan);
//! 2. validate ring capacity + MTU (fail-closed);
//! 3. retry-driven acquisition: up to 15 attempts spaced 1 s, each
//!    attempt = reuse-open → create fallback (the derived GUID goes
//!    ONLY to the create path);
//! 4. start the single session (one adapter — one session, pinned
//!    Wintun contract; ownership enforces it).
//!
//! Interface configuration (addresses/DNS/NLMTU/routes via iphlpapi,
//! its own retry cycle) lands with C.7d4c (ELEVATED live gates) over
//! the dedicated `aeris-iphlpapi` boundary crate (C.7d4a shipped the
//! enumeration surface — AGENTS §2 boundaries).

use std::time::Duration;

use aeris_wintun::{Adapter, Guid, Session, WintunError, WintunLibrary};

use crate::device::{
    AdapterSource, DEFAULT_RING_CAPACITY, DEVICE_START_RETRY_ATTEMPTS, DEVICE_START_RETRY_DELAY,
    DeviceStartRequest, FrameWrite, TUNNEL_TYPE, TunDevice, derive_guid, open_or_create_adapter,
    resolve_device_name, validate_frame_size, validate_mtu, validate_ring_capacity,
    with_device_start_retry,
};
use crate::error::TunError;

/// A live Wintun-backed TUN device (C.7b).
///
/// Ownership enforces the pinned one-adapter-one-session contract:
/// [`WintunTunDevice::start`] acquires the adapter and starts the
/// single session exactly once; [`TunDevice::close`] ends the session
/// (RAII: the adapter closes when this value drops). A second
/// [`TunDevice::start`]-equivalent on the same instance is impossible
/// by construction — the type is consumed at creation.
// J (P3-C C.7b): every path below needs the official wintun.dll +
// admin rights — live gate tests/wintun_device_live_gates.rs.
pub struct WintunTunDevice {
    name: String,
    mtu: u32,
    ring_capacity: usize,
    adapter: Adapter,
    adapter_source: AdapterSource,
    session: Option<Session>,
    dropped_frames: u64,
}

impl WintunTunDevice {
    /// Start a device per the C.7b contract (naming → validation →
    /// retry-driven open/create → single session).
    ///
    /// `mtu` must pass the device-domain validation (the config layer
    /// validates the same bound at build time; the device re-checks
    /// fail-closed — defence in depth).
    pub fn start(
        library: &WintunLibrary,
        request: &DeviceStartRequest,
        mtu: u32,
    ) -> Result<Self, TunError> {
        let name = resolve_device_name(&request.device, &request.occupied_names)?;
        let ring_capacity = request.ring_capacity.unwrap_or(DEFAULT_RING_CAPACITY);
        validate_ring_capacity(ring_capacity)?;
        validate_mtu(mtu)?;
        // Identity derivation: deterministic per name; the GUID is
        // passed only to the create path (reuse-open keeps the
        // adapter's existing identity).
        let guid = derive_guid(&name);

        // Retry-driven acquisition: each attempt re-runs the reuse-open
        // → create fallback; exhaustion surfaces the policy diagnostics.
        let (adapter, adapter_source) = with_device_start_retry(
            DEVICE_START_RETRY_ATTEMPTS,
            DEVICE_START_RETRY_DELAY,
            &mut |delay: Duration| std::thread::sleep(delay),
            &mut |_| {
                open_or_create_adapter(
                    &name,
                    |adapter_name| {
                        library
                            .open_adapter(adapter_name)
                            .map_err(|err| err.to_string())
                    },
                    |adapter_name| {
                        // The derived spelling is canonical by
                        // construction; the parse guard keeps the
                        // boundary fail-closed.
                        let parsed = Guid::parse(&guid).map_err(|err| err.to_string())?;
                        library
                            .create_adapter(adapter_name, TUNNEL_TYPE, Some(&parsed))
                            .map_err(|err| err.to_string())
                    },
                )
            },
        )?;

        // One adapter — one session (pinned Wintun contract).
        let session = adapter
            .start_session(ring_capacity)
            .map_err(|err| TunError::DeviceUnavailable(err.to_string()))?;

        Ok(Self {
            name,
            mtu,
            ring_capacity,
            adapter,
            adapter_source,
            session: Some(session),
            dropped_frames: 0,
        })
    }

    /// Frames dropped because the send ring was full (diagnostics).
    #[must_use]
    pub fn dropped_frames(&self) -> u64 {
        self.dropped_frames
    }

    /// Resolved ring capacity actually started (diagnostics).
    #[must_use]
    pub fn ring_capacity(&self) -> usize {
        self.ring_capacity
    }

    /// Adapter LUID (boundary passthrough; diagnostics/routing input).
    pub fn luid(&self) -> Result<u64, TunError> {
        self.adapter
            .luid()
            .map_err(|err| TunError::DeviceUnavailable(err.to_string()))
    }

    /// How the adapter was acquired (diagnostics: reuse vs create —
    /// the C.7d logging channel reports it).
    #[must_use]
    pub fn adapter_source(&self) -> AdapterSource {
        self.adapter_source
    }
}

impl TunDevice for WintunTunDevice {
    fn name(&self) -> &str {
        &self.name
    }

    fn mtu(&self) -> u32 {
        self.mtu
    }

    fn read_frame(&mut self) -> Result<Option<Vec<u8>>, TunError> {
        let session = self.session.as_ref().ok_or(TunError::DeviceClosed)?;
        match session.receive_packet() {
            // Copy + immediate release: the owned frame never lets a
            // ring borrow escape the boundary (reference Read parity).
            Ok(packet) => Ok(Some(packet.to_vec())),
            // Ring empty right now: the forwarder decides how to wait.
            Err(WintunError::BufferExhausted) => Ok(None),
            Err(WintunError::AdapterTerminating) => Err(TunError::DeviceClosed),
            Err(err) => Err(TunError::DeviceUnavailable(err.to_string())),
        }
    }

    fn write_frame(&mut self, frame: &[u8]) -> Result<FrameWrite, TunError> {
        let session = self.session.as_ref().ok_or(TunError::DeviceClosed)?;
        // MTU application at the device layer (fail-closed): oversized
        // frames are refused here; fragmentation belongs to the stack.
        validate_frame_size(frame.len(), self.mtu)?;
        match session.allocate_send_packet(frame.len()) {
            Ok(mut packet) => {
                packet.as_mut_slice().copy_from_slice(frame);
                packet.send();
                Ok(FrameWrite::Written)
            }
            // Ring full: drop with a diagnostic counter (reference
            // product behaviour — documented, never an error).
            Err(WintunError::BufferFull) => {
                self.dropped_frames += 1;
                Ok(FrameWrite::DroppedRingFull)
            }
            Err(WintunError::AdapterTerminating) => Err(TunError::DeviceClosed),
            Err(err) => Err(TunError::DeviceUnavailable(err.to_string())),
        }
    }

    fn close(&mut self) -> Result<(), TunError> {
        // Idempotent: taking the session ends it exactly once (RAII);
        // the adapter closes when this value drops.
        self.session = None;
        Ok(())
    }
}
