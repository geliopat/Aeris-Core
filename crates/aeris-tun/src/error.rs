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
