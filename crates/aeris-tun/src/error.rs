//! Typed errors of the TUN slice (fail-closed boundary, D-35).

/// Errors produced by the TUN configuration model and stack resolver.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TunError {
    /// `tun.stack` carries a value outside the approved Aeris set
    /// (`system`/`rips`/`mixed`/`auto`/`mips`). The reference rejects
    /// unknown stacks too (sing-tun `NewStack` default arm).
    #[error("unknown tun stack: {0:?}")]
    UnknownStack(String),

    /// `tun.congestion-controller` carries a value outside the approved
    /// Aeris set (`cubic`/`bbr`/`bbr3`; `reno` is accepted as a mapped
    /// spelling per the owner decision 25.12). The reference rejects
    /// unknown controllers too (sing-tun `NewMipstack`: "invalid TCP
    /// congestion control").
    #[error("unknown congestion controller: {0:?}")]
    UnknownCongestionController(String),

    /// `kill-switch.mode` carries a value outside the approved Aeris
    /// set (`off`/`proxy-only`/`strict`/`persistent`); the contract is
    /// fixed in ARCHITECTURE §5 (C.5b, 25.12). Fail-closed: an
    /// unknown spelling never silently selects a weaker mode.
    #[error("unknown kill switch mode: {0:?}")]
    UnknownKillSwitchMode(String),

    /// No TUN device is available for the requested mode (Wintun driver
    /// missing / adapter not creatable). Explicit diagnostics, never a
    /// silent policy change (SPECIFICATION §4).
    #[error("tun device unavailable: {0}")]
    DeviceUnavailable(String),

    /// Both the reuse-open and the create-fallback failed to acquire a
    /// device adapter (C.7b open→create contract). Both boundary
    /// messages are carried so the operator sees which stage failed;
    /// neither echoes input content beyond the Win32 codes / fixed
    /// strings the boundary produces (D-35).
    #[error("tun device unavailable: open failed ({open}); create failed ({create})")]
    DeviceOpenCreateFailed {
        /// Message of the failed reuse-open attempt.
        open: String,
        /// Message of the failed create attempt.
        create: String,
    },

    /// The retry-driven device start exhausted its whole policy and
    /// still failed (C.7b: up to `DEVICE_START_RETRY_ATTEMPTS` attempts
    /// spaced `DEVICE_START_RETRY_DELAY`). The last attempt's message is
    /// carried as diagnostics.
    #[error("tun device start failed after {attempts} attempts: {last_reason}")]
    RetryExhausted {
        /// Number of attempts the policy allowed.
        attempts: usize,
        /// Deterministic message of the last failed attempt.
        last_reason: String,
    },

    /// The retry-driven interface configuration exhausted its whole
    /// policy and still failed (C.7d4c: the same attempt/delay policy
    /// as the device start — FACT D6-6). The last attempt's message is
    /// carried as diagnostics (no address content beyond the boundary's
    /// Win32 codes / fixed strings — D-35).
    #[error("interface configuration failed after {attempts} attempts: {last_reason}")]
    ConfigRetryExhausted {
        /// Number of attempts the policy allowed.
        attempts: usize,
        /// Deterministic message of the last failed attempt.
        last_reason: String,
    },

    /// The device instance already holds its single session (pinned
    /// Wintun contract: one adapter — one session; C.7b).
    #[error("tun device session already active")]
    SessionAlreadyActive,

    /// The device session is not active yet (start has not run, or the
    /// device was closed) — frame operations are refused fail-closed
    /// (C.7b).
    #[error("tun device session is not active")]
    SessionInactive,

    /// The device was closed; further frame operations are refused
    /// (fail-closed, C.7b).
    #[error("tun device is closed")]
    DeviceClosed,

    /// A frame exceeds the configured device MTU (C.7b: MTU application
    /// at the device layer, fail-closed; fragmentation belongs to the
    /// stack, not the device).
    #[error("frame size {size} exceeds device mtu {mtu}")]
    FrameTooLarge {
        /// Frame length in bytes.
        size: usize,
        /// Device MTU in bytes.
        mtu: u32,
    },

    /// A ring capacity outside the pinned Wintun contract: a power of
    /// two in 128 KiB (0x20000)..=64 MiB (0x4000000). The boundary
    /// crate re-validates at the FFI edge; the domain mirrors the
    /// policy so every target can test it (C.7b).
    #[error("invalid ring capacity {0}: must be a power of two in 131072..=67108864")]
    InvalidRingCapacity(usize),

    /// A configuration field failed validation. `field` is the YAML key
    /// path (parity with the reference field naming), `reason` the
    /// deterministic failure description.
    #[error("invalid tun field {field}: {reason}")]
    InvalidField {
        /// YAML key path of the offending field.
        field: &'static str,
        /// Deterministic failure description.
        reason: String,
    },
}

#[cfg(test)]
mod tests {
    use super::TunError;

    #[test]
    fn display_messages_are_field_bound() {
        let err = TunError::UnknownStack("quic".to_owned());
        assert_eq!(err.to_string(), "unknown tun stack: \"quic\"");

        let err = TunError::UnknownCongestionController("westwood".to_owned());
        assert_eq!(
            err.to_string(),
            "unknown congestion controller: \"westwood\""
        );

        let err = TunError::DeviceUnavailable("wintun adapter creation failed".to_owned());
        assert!(err.to_string().contains("wintun adapter"), "{err}");

        let err = TunError::DeviceOpenCreateFailed {
            open: "open failed (Win32 error 2)".to_owned(),
            create: "create failed (Win32 error 5)".to_owned(),
        };
        assert_eq!(
            err.to_string(),
            "tun device unavailable: open failed (open failed (Win32 error 2)); create failed (create failed (Win32 error 5))"
        );

        let err = TunError::RetryExhausted {
            attempts: 15,
            last_reason: "last attempt failed".to_owned(),
        };
        assert_eq!(
            err.to_string(),
            "tun device start failed after 15 attempts: last attempt failed"
        );

        assert_eq!(
            TunError::SessionAlreadyActive.to_string(),
            "tun device session already active"
        );
        assert_eq!(
            TunError::SessionInactive.to_string(),
            "tun device session is not active"
        );
        assert_eq!(TunError::DeviceClosed.to_string(), "tun device is closed");
        assert_eq!(
            TunError::FrameTooLarge {
                size: 1501,
                mtu: 1500
            }
            .to_string(),
            "frame size 1501 exceeds device mtu 1500"
        );
        assert_eq!(
            TunError::InvalidRingCapacity(0x10000).to_string(),
            "invalid ring capacity 65536: must be a power of two in 131072..=67108864"
        );

        let err = TunError::InvalidField {
            field: "tun.udp-timeout",
            reason: "negative timeout".to_owned(),
        };
        assert_eq!(
            err.to_string(),
            "invalid tun field tun.udp-timeout: negative timeout"
        );
    }

    #[test]
    fn error_equality_is_structural() {
        assert_eq!(
            TunError::InvalidField {
                field: "tun.mtu",
                reason: "x".to_owned()
            },
            TunError::InvalidField {
                field: "tun.mtu",
                reason: "x".to_owned()
            }
        );
        assert_ne!(
            TunError::InvalidField {
                field: "tun.mtu",
                reason: "x".to_owned()
            },
            TunError::InvalidField {
                field: "tun.mtu",
                reason: "y".to_owned()
            }
        );
    }
}
