//! Typed errors without secret leakage (workspace convention: AGENTS §4).

/// NTP client/service errors. Messages carry only addresses and kinds —
/// no key material exists in this crate, but the discipline is uniform.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NtpError {
    /// UDP I/O failure (send/recv).
    #[error("ntp udp io: {source}")]
    Io {
        /// Underlying OS error.
        source: std::io::Error,
    },
    /// The exchange did not complete within the 5-second deadline
    /// (parity: reference `defaultTimeout` socket deadline).
    #[error("ntp exchange timed out")]
    Timeout,
    /// The server answered with fewer than 48 bytes (the reference reads a
    /// fixed-size `msg`; a short read is an I/O error there — surfaced as a
    /// distinct kind here for diagnosability).
    #[error("ntp response too short: {len} of 48 bytes")]
    ShortResponse {
        /// Bytes actually received.
        len: usize,
    },
    /// The service was stopped while an update was in flight (parity:
    /// cancelled context — clean exit without touching the offset).
    #[error("ntp service stopped")]
    Stopped,
}

impl NtpError {
    pub(crate) fn io(source: std::io::Error) -> Self {
        Self::Io { source }
    }

    /// Whether the error is a cancellation (service stopped) — the service
    /// loop exits cleanly on it (parity: `srv.ctx.Err() != nil → return nil`).
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        matches!(self, Self::Stopped)
    }
}
