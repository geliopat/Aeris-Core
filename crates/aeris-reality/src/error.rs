//! Typed errors for REALITY handshake failures.
//!
//! Security invariant: no error variant carries key material, short IDs,
//! or certificate contents. Diagnostics reference field paths only.

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Public key is malformed or has wrong length.
    #[error("invalid REALITY public key: expected 32 bytes X25519")]
    InvalidPublicKey,

    /// Short ID has invalid length (must be 8 bytes or empty).
    #[error("invalid REALITY short ID: expected 8 bytes or empty")]
    InvalidShortId,

    /// HKDF derivation failed (aws-lc-rs internal error).
    #[error("REALITY auth key derivation failed")]
    AuthKeyDerivation,

    /// AES-GCM sealing failed.
    #[error("REALITY session ID seal failed")]
    SessionSeal,

    /// AES-GCM opening failed (authentication failure).
    #[error("REALITY session ID open failed: authentication error")]
    SessionOpen,

    /// Decrypted session plaintext has wrong length.
    #[error("REALITY session plaintext length mismatch")]
    SessionPlaintextLength,

    /// Timestamp outside allowed drift window.
    #[error("REALITY timestamp expired: drift exceeds max_time_diff")]
    TimestampExpired,

    /// Short ID not recognized by server.
    #[error("REALITY short ID not recognized")]
    ShortIdMismatch,

    /// Server certificate HMAC verification failed (potential MITM).
    #[error("REALITY certificate verification failed: HMAC mismatch (potential MITM)")]
    CertHmacMismatch,

    /// ML-DSA-65 signature verification failed.
    #[error("REALITY ML-DSA-65 signature verification failed")]
    MldsaVerifyFailed,

    /// ML-DSA-65 seed/key is malformed.
    #[error("invalid REALITY ML-DSA-65 key material")]
    InvalidMldsaKey,

    /// TLS 1.3 handshake failed (transport-level).
    #[error("REALITY TLS 1.3 handshake failed")]
    Handshake,

    /// Transport I/O failed (socket read/write). Carries only the error kind.
    #[error("REALITY transport I/O failed: {0:?}")]
    Io(std::io::ErrorKind),

    /// An operation exceeded its deadline.
    #[error("REALITY operation timed out")]
    Timeout,

    /// The server sent a TLS alert before the handshake completed.
    #[error("REALITY server sent alert: level {level}, description {description}")]
    ServerAlert { level: u8, description: u8 },

    /// The plaintext payload does not fit one TLS record's room.
    #[error("REALITY payload does not fit a single TLS record room")]
    RecordTooLarge,

    /// Configuration error (e.g. missing public key).
    #[error("REALITY configuration error: {field}")]
    Config { field: &'static str },
}

impl Error {
    /// Field path for diagnostics (never values).
    #[must_use]
    pub fn field(&self) -> &'static str {
        match self {
            Self::InvalidPublicKey => "public_key",
            Self::InvalidShortId
            | Self::SessionSeal
            | Self::SessionOpen
            | Self::SessionPlaintextLength => "session_id",
            Self::AuthKeyDerivation => "auth_key",
            Self::TimestampExpired => "timestamp",
            Self::ShortIdMismatch => "short_id",
            Self::CertHmacMismatch => "certificate",
            Self::MldsaVerifyFailed => "certificate.extensions",
            Self::InvalidMldsaKey => "mldsa65",
            Self::Handshake | Self::ServerAlert { .. } => "tls",
            Self::Io(_) => "transport",
            Self::Timeout => "deadline",
            Self::RecordTooLarge => "payload",
            Self::Config { .. } => "config",
        }
    }
}
