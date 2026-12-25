//! Test-support device double (C.7b): deterministic frame semantics
//! without a Wintun driver.
//!
//! This module is PUBLIC test-support surface (not production API):
//! downstream slices (forwarder C.7c, lifecycle C.7d) exercise their
//! device contracts against [`FakeTunDevice`] without admin rights or
//! the official `wintun.dll`. The double mirrors the domain policy of
//! [`crate::device`] exactly — the same check order as the contract:
//!
//! 1. closed device → [`TunError::DeviceClosed`];
//! 2. session not started → [`TunError::SessionInactive`];
//! 3. frame over MTU → [`TunError::FrameTooLarge`] (writes only);
//! 4. ring full → drop with counter (writes only, never an error).
//!
//! The one-adapter-one-session rule is enforced by
//! [`FakeTunDevice::start_session`]: a second start refuses with
//! [`TunError::SessionAlreadyActive`].

use std::collections::VecDeque;

use crate::device::{FrameWrite, TunDevice, validate_frame_size};
use crate::error::TunError;

/// Deterministic [`TunDevice`] double (see the module docs for the
/// check order and the session contract).
#[derive(Debug)]
pub struct FakeTunDevice {
    name: String,
    mtu: u32,
    session_active: bool,
    closed: bool,
    ring_full: bool,
    rx_queue: VecDeque<Vec<u8>>,
    tx_log: Vec<Vec<u8>>,
    dropped_frames: u64,
}

impl FakeTunDevice {
    /// Create a device with the given name/MTU (session inactive
    /// until [`FakeTunDevice::start_session`]).
    #[must_use]
    pub fn new(name: impl Into<String>, mtu: u32) -> Self {
        Self {
            name: name.into(),
            mtu,
            session_active: false,
            closed: false,
            ring_full: false,
            rx_queue: VecDeque::new(),
            tx_log: Vec::new(),
            dropped_frames: 0,
        }
    }

    /// Activate the single session (one adapter — one session: a
    /// second start refuses fail-closed).
    pub fn start_session(&mut self) -> Result<(), TunError> {
        if self.closed {
            return Err(TunError::DeviceClosed);
        }
        if self.session_active {
            return Err(TunError::SessionAlreadyActive);
        }
        self.session_active = true;
        Ok(())
    }

    /// Queue a receive-side frame (returned by the next
    /// [`TunDevice::read_frame`] calls, FIFO).
    pub fn push_rx_frame(&mut self, frame: Vec<u8>) {
        self.rx_queue.push_back(frame);
    }

    /// Script the send-ring-full condition (writes drop with the
    /// diagnostic counter while set).
    pub fn set_ring_full(&mut self, full: bool) {
        self.ring_full = full;
    }

    /// Frames accepted by the device (send side, in write order).
    #[must_use]
    pub fn tx_log(&self) -> &[Vec<u8>] {
        &self.tx_log
    }

    /// Frames dropped because the send ring was full.
    #[must_use]
    pub fn dropped_frames(&self) -> u64 {
        self.dropped_frames
    }

    /// Whether the single session is active.
    #[must_use]
    pub fn session_active(&self) -> bool {
        self.session_active
    }
}

impl TunDevice for FakeTunDevice {
    fn name(&self) -> &str {
        &self.name
    }

    fn mtu(&self) -> u32 {
        self.mtu
    }

    fn read_frame(&mut self) -> Result<Option<Vec<u8>>, TunError> {
        if self.closed {
            return Err(TunError::DeviceClosed);
        }
        if !self.session_active {
            return Err(TunError::SessionInactive);
        }
        Ok(self.rx_queue.pop_front())
    }

    fn write_frame(&mut self, frame: &[u8]) -> Result<FrameWrite, TunError> {
        if self.closed {
            return Err(TunError::DeviceClosed);
        }
        if !self.session_active {
            return Err(TunError::SessionInactive);
        }
        validate_frame_size(frame.len(), self.mtu)?;
        if self.ring_full {
            self.dropped_frames += 1;
            return Ok(FrameWrite::DroppedRingFull);
        }
        self.tx_log.push(frame.to_vec());
        Ok(FrameWrite::Written)
    }

    fn close(&mut self) -> Result<(), TunError> {
        // Idempotent close (RAII parity: the boundary ends the session
        // exactly once; repeated calls stay inert).
        self.session_active = false;
        self.closed = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_enforces_session_and_close_rules() {
        let mut device = FakeTunDevice::new("aeris0", 1500);
        // Frame ops before the session start refuse fail-closed.
        assert!(matches!(
            device.read_frame(),
            Err(TunError::SessionInactive)
        ));
        assert!(matches!(
            device.write_frame(b"x"),
            Err(TunError::SessionInactive)
        ));
        // One adapter — one session.
        device.start_session().unwrap();
        assert!(device.session_active());
        assert!(matches!(
            device.start_session(),
            Err(TunError::SessionAlreadyActive)
        ));
        // Frames flow in FIFO order; empty ring reads None.
        device.push_rx_frame(vec![1, 2, 3]);
        device.push_rx_frame(vec![4]);
        assert_eq!(device.read_frame().unwrap(), Some(vec![1, 2, 3]));
        assert_eq!(device.read_frame().unwrap(), Some(vec![4]));
        assert_eq!(device.read_frame().unwrap(), None);
        // Writes land in the send log; ring-full drops with counter.
        assert_eq!(device.write_frame(b"hello").unwrap(), FrameWrite::Written);
        device.set_ring_full(true);
        assert_eq!(
            device.write_frame(b"dropped").unwrap(),
            FrameWrite::DroppedRingFull
        );
        assert_eq!(device.dropped_frames(), 1);
        assert_eq!(device.tx_log(), &[b"hello".to_vec()]);
        // Close is idempotent; post-close ops refuse fail-closed; a
        // session start after close refuses too.
        device.close().unwrap();
        device.close().unwrap();
        assert!(!device.session_active());
        assert!(matches!(device.read_frame(), Err(TunError::DeviceClosed)));
        assert!(matches!(
            device.write_frame(b"x"),
            Err(TunError::DeviceClosed)
        ));
        assert!(matches!(
            device.start_session(),
            Err(TunError::DeviceClosed)
        ));
    }

    #[test]
    fn check_order_is_closed_before_session_before_mtu() {
        let mut device = FakeTunDevice::new("aeris1", 68);
        // Over-MTU write refuses before any ring scripting matters.
        device.start_session().unwrap();
        assert!(matches!(
            device.write_frame(&[0u8; 69]),
            Err(TunError::FrameTooLarge { size: 69, mtu: 68 })
        ));
        // Closed outranks everything: close, then even a session start
        // refuses with DeviceClosed (not SessionAlreadyActive).
        device.close().unwrap();
        assert!(matches!(
            device.write_frame(&[0u8; 1]),
            Err(TunError::DeviceClosed)
        ));
    }

    #[test]
    fn accessors_mirror_construction() {
        let device = FakeTunDevice::new("MyTun", 9000);
        assert_eq!(device.name(), "MyTun");
        assert_eq!(device.mtu(), 9000);
        assert!(!device.session_active());
        assert_eq!(device.dropped_frames(), 0);
        assert!(device.tx_log().is_empty());
    }
}
