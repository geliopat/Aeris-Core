//! XHTTP mode resolution.
//!
//! Reference: Xray `splithttp/dialer.go` (mode resolution on dial) and Mihomo
//! `transport/xhttp/config.go` `EffectiveMode` — identical semantics:
//!
//! - explicit `packet-up` / `stream-up` / `stream-one` pass through;
//! - `""` / `auto` resolves by context: REALITY present → `stream-one`, or
//!   `stream-up` when separate download settings exist; otherwise `packet-up`.

use crate::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    PacketUp,
    StreamUp,
    StreamOne,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PacketUp => "packet-up",
            Self::StreamUp => "stream-up",
            Self::StreamOne => "stream-one",
        }
    }
}

/// Resolves the effective mode for a dial. `has_reality` and
/// `has_download_settings` describe the dial context (the wiring layer knows
/// whether REALITY is configured and whether `downloadSettings` is present).
pub fn effective_mode(
    mode_spec: &str,
    has_reality: bool,
    has_download_settings: bool,
) -> Result<Mode> {
    match mode_spec {
        "" | "auto" => {
            if has_reality {
                Ok(if has_download_settings {
                    Mode::StreamUp
                } else {
                    Mode::StreamOne
                })
            } else {
                Ok(Mode::PacketUp)
            }
        }
        "packet-up" => Ok(Mode::PacketUp),
        "stream-up" => Ok(Mode::StreamUp),
        "stream-one" => Ok(Mode::StreamOne),
        _ => Err(Error::InvalidMode),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_modes_pass_through() {
        assert_eq!(
            effective_mode("packet-up", false, false).unwrap(),
            Mode::PacketUp
        );
        assert_eq!(
            effective_mode("stream-up", false, true).unwrap(),
            Mode::StreamUp
        );
        assert_eq!(
            effective_mode("stream-one", true, false).unwrap(),
            Mode::StreamOne
        );
    }

    #[test]
    fn auto_resolves_without_reality() {
        assert_eq!(effective_mode("", false, false).unwrap(), Mode::PacketUp);
        assert_eq!(effective_mode("auto", false, true).unwrap(), Mode::PacketUp);
    }

    #[test]
    fn auto_resolves_with_reality() {
        assert_eq!(effective_mode("", true, false).unwrap(), Mode::StreamOne);
        assert_eq!(
            effective_mode("auto", true, false).unwrap(),
            Mode::StreamOne
        );
        assert_eq!(effective_mode("", true, true).unwrap(), Mode::StreamUp);
    }

    #[test]
    fn unknown_mode_rejected() {
        assert_eq!(
            effective_mode("packet-down", false, false).unwrap_err(),
            Error::InvalidMode
        );
        assert_eq!(
            effective_mode("Auto", false, false).unwrap_err(),
            Error::InvalidMode
        );
    }

    #[test]
    fn mode_as_str_round_trips_through_resolution() {
        assert_eq!(Mode::PacketUp.as_str(), "packet-up");
        assert_eq!(Mode::StreamUp.as_str(), "stream-up");
        assert_eq!(Mode::StreamOne.as_str(), "stream-one");
        // Each spelling resolves back to the same mode (explicit passthrough).
        for mode in [Mode::PacketUp, Mode::StreamUp, Mode::StreamOne] {
            assert_eq!(effective_mode(mode.as_str(), false, false).unwrap(), mode);
        }
    }
}
