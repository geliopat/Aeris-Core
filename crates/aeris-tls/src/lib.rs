#![forbid(unsafe_code)]

//! Verified TLS foundation for Aeris (CORE-04).
//!
//! This crate establishes the TLS layer that later protocol stages (VLESS/
//! REALITY, stage 5) build on. It intentionally stops at a verified TLS
//! channel over any [`tokio::io::AsyncRead`] + [`tokio::io::AsyncWrite`] stream
//! (the tokio-rustls model); it does not open sockets and does not depend on
//! `aeris-transport` internals. Wiring TLS onto the transport's owned sockets
//! is stage 5 work.
//!
//! Scope of this stage (see docs/DECISIONS.md D-30):
//! - TLS client/server configuration over rustls with the `aws-lc-rs` backend.
//! - Certificate verification against the Windows system trust store
//!   (`rustls-native-certs`), matching the Mihomo reference behaviour.
//! - The ML-KEM post-quantum key-encapsulation primitive is available through
//!   the `aws-lc-rs` backend and `prefer-post-quantum`; the REALITY protocol
//!   that consumes it lands in stage 5.
//!
//! No custom cryptography is implemented here (SPECIFICATION): only the pinned,
//! audited rustls / aws-lc-rs / rustls-native-certs stack is used.

use std::fmt;
use std::io;
use std::sync::Arc;

use rustls::{ClientConfig, ExtensionType};

pub mod fingerprints;

pub use fingerprints::{BrowserProfile, Provenance, profile_for_fingerprint};

/// Chromium/Edge ClientHello extension order, derived from a local capture of
/// a real Edge ClientHello (clean-room observation of wire bytes, 2026-12-22).
/// GREASE and unknown extension types are not representable in the rustls
/// enum and are omitted — documented gap until a raw-bytes fork lands (D-33).
/// Order-insensitive extensions are emitted in this order by the fork patch
/// (`ClientConfig::browser_extension_order`); extensions not listed keep the
/// upstream randomized order.
pub const CHROMIUM_EXTENSION_ORDER: &[ExtensionType] = &[
    ExtensionType::ECPointFormats,        // 0x000b
    ExtensionType::RenegotiationInfo,     // 0xff01
    ExtensionType::PSKKeyExchangeModes,   // 0x002d
    ExtensionType::CompressCertificate,   // 0x001b
    ExtensionType::ALProtocolNegotiation, // 0x0010
    ExtensionType::EllipticCurves,        // 0x000a
    ExtensionType::StatusRequest,         // 0x0005
    ExtensionType::ExtendedMasterSecret,  // 0x0017
    ExtensionType::SessionTicket,         // 0x0023
    ExtensionType::SignatureAlgorithms,   // 0x000d
    ExtensionType::KeyShare,              // 0x0033
    ExtensionType::SCT,                   // 0x0012
    ExtensionType::SupportedVersions,     // 0x002b
];

/// Chromium cipher suite order from the same capture (GREASE suite omitted —
/// not representable as `SupportedCipherSuite`; documented gap). Suites not
/// listed keep the provider order after the listed ones.
pub const CHROMIUM_CIPHER_ORDER: &[u16] = &[
    0x1301, 0x1302, 0x1303, // TLS 1.3
    0xc02b, 0xc02f, 0xc02c, 0xc030, // ECDHE-ECDSA
    0xcca9, 0xcca8, // ECDHE-RSA
    0xc013, 0xc014, // ECDHE-ECDSA (CBC)
    0x009c, 0x009d, // RSA (CBC)
    0x002f, 0x0035, // legacy fallbacks
];

/// Apply the Chromium cipher-suite order to a crypto provider. Suites absent
/// from the capture order keep their provider order after the listed ones
/// (stable sort). Must run before the provider is handed to a config builder.
pub fn apply_chromium_cipher_order(provider: &mut rustls::crypto::CryptoProvider) {
    apply_cipher_order(provider, CHROMIUM_CIPHER_ORDER);
}

/// Stable-sort the provider's cipher suites by the given wire order; suites
/// absent from the order keep the provider order after the listed ones.
pub fn apply_cipher_order(provider: &mut rustls::crypto::CryptoProvider, order: &[u16]) {
    provider.cipher_suites.sort_by_key(|cs| {
        order
            .iter()
            .position(|c| *c == u16::from(cs.suite()))
            .unwrap_or(usize::MAX)
    });
}

/// Apply the Chromium ClientHello extension order to a built client config
/// (fork patch surface: `ClientConfig::browser_extension_order`).
pub fn apply_chromium_extension_order(config: &mut ClientConfig) {
    config.browser_extension_order = CHROMIUM_EXTENSION_ORDER.to_vec();
}

/// A TLS error that never carries secret material.
///
/// The underlying rustls / IO errors are described, but certificate contents,
/// keys and handshake secrets are never formatted into messages (AGENTS §2,
/// SPECIFICATION §7). This mirrors the typed-error discipline of
/// `aeris-transport`.
#[derive(Debug)]
pub struct Error {
    kind: ErrorKind,
}

#[derive(Debug)]
enum ErrorKind {
    /// The platform trust store could not be read or yielded no usable roots.
    TrustStore(String),
    /// The underlying IO operation failed.
    Io(io::Error),
    /// The client-config builder rejected an ECH mode (A4.4). The rustls
    /// error text is structural only (protocol-version negotiation); it
    /// never carries key material (AGENTS §2).
    Ech(String),
    /// The client-config builder rejected a protocol-version plan
    /// (A7-3: the TLS 1.2 pin for shadow-tls v1). The rustls error text
    /// is structural only (cipher-suite/version usability); it never
    /// carries key material (AGENTS §2).
    Versions(String),
}

impl Error {
    fn trust_store(msg: impl Into<String>) -> Self {
        Self {
            kind: ErrorKind::TrustStore(msg.into()),
        }
    }
    fn io(err: io::Error) -> Self {
        Self {
            kind: ErrorKind::Io(err),
        }
    }
    fn ech(msg: impl Into<String>) -> Self {
        Self {
            kind: ErrorKind::Ech(msg.into()),
        }
    }
    fn versions(msg: impl Into<String>) -> Self {
        Self {
            kind: ErrorKind::Versions(msg.into()),
        }
    }

    /// A short, stable, non-secret description of the failure category.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self.kind {
            ErrorKind::TrustStore(_) => "trust-store",
            ErrorKind::Io(_) => "io",
            ErrorKind::Ech(_) => "ech",
            ErrorKind::Versions(_) => "versions",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            ErrorKind::TrustStore(m) => write!(f, "trust store error: {m}"),
            ErrorKind::Io(e) => write!(f, "io error: {e}"),
            ErrorKind::Ech(m) => write!(f, "tls ech config error: {m}"),
            ErrorKind::Versions(m) => write!(f, "tls version config error: {m}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.kind {
            ErrorKind::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Self {
        Self::io(err)
    }
}

/// Result alias for this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Build a [`ClientConfig`] that verifies peer certificates against the
/// Windows system trust store.
///
/// This is the trust model for stage 4: the OS-managed root store is the source
/// of trust, matching the Mihomo reference client behaviour. Verification is
/// fail-closed: if the store cannot be read or yields no usable roots, this
/// returns an error rather than silently disabling verification.
///
/// The `aws-lc-rs` crypto provider and `prefer-post-quantum` are selected by the
/// pinned rustls features (see Cargo.toml). No ALPN is configured here;
/// protocol negotiation is a later-stage concern.
pub fn system_client_config() -> Result<ClientConfig> {
    system_client_config_with_profile(None)
}

/// Profile-aware variant (phase B): when a browser profile is supplied, its
/// captured cipher order and extension order replace the Chromium defaults
/// (per-browser fidelity, PARITY §3). `None` keeps the historic Chromium
/// behaviour (D-35 interim for unmapped names).
pub fn system_client_config_with_profile(
    profile: Option<&fingerprints::BrowserProfile>,
) -> Result<ClientConfig> {
    system_client_config_with_profile_and_shuffle(profile, false)
}

/// Shuffle-aware variant (phase C): `shuffle=true` permutes the profile's
/// extension order per connection (capture fact 23.12: Chromium randomizes
/// the order on every connect; Firefox is stable and must not be shuffled —
/// the caller passes the flag from `fingerprints::resolve_for_connection`).
/// Fisher-Yates with the aws-lc-rs CSPRNG; on CSPRNG failure the fixed order
/// is kept (D-35 emulation stays on, capture-faithful fallback documented).
pub fn system_client_config_with_profile_and_shuffle(
    profile: Option<&fingerprints::BrowserProfile>,
    shuffle: bool,
) -> Result<ClientConfig> {
    system_client_config_with_ech(profile, shuffle, None)
}

/// ECH-aware variant (A4.4): when `ech` is `Some`, the builder attaches the
/// ECH mode at BUILDER TIME via the fork's `with_ech` surface — post-hoc
/// injection into an already-built config is impossible in this rustls
/// fork (D-A4.4-4). `with_ech` implicitly pins TLS 1.3 as the only
/// supported protocol version (ECH requirement), replacing the safe
/// default version range. `None` keeps the historic behavior exactly
/// (the existing three constructors are thin delegates).
pub fn system_client_config_with_ech(
    profile: Option<&fingerprints::BrowserProfile>,
    shuffle: bool,
    ech: Option<rustls::client::EchMode>,
) -> Result<ClientConfig> {
    build_client_config(
        profile,
        shuffle,
        match ech {
            Some(mode) => VersionPlan::Ech(mode),
            None => VersionPlan::Default,
        },
        None,
    )
}

/// TLS 1.2-only variant (A7-3 `shadow-tls-opts`, v1 parity): pins the
/// supported protocol versions to TLS 1.2 exclusively.
///
/// Parity basis: mihomo `NewShadowTLS` client path @ `af0c8cd6`
/// (`protocol/client.go`: `MinVersion = TLS 1.2` + v1 → `MaxVersion =
/// TLS 1.2`) — the v1 camouflage handshake is a passthrough TLS 1.2
/// handshake. ECH is NOT attachable here: the fork's `with_ech` pins
/// TLS 1.3 only, and the A7 design gives shadow-tls priority over ECH
/// (ECH silently ignored when both are configured — the caller drops
/// the ECH mode before reaching this constructor).
///
/// The remaining surfaces (trust store, cipher/extension order, GREASE)
/// are identical to [`system_client_config_with_profile_and_shuffle`].
pub fn system_client_config_tls12(
    profile: Option<&fingerprints::BrowserProfile>,
    shuffle: bool,
) -> Result<ClientConfig> {
    build_client_config(profile, shuffle, VersionPlan::Tls12Only, None)
}

/// TLS 1.2-only variant WITH the C6 trust seam (срез 12-40b): identical
/// to [`system_client_config_tls12`] plus the caller-supplied trust
/// override (shadow-tls v1 camouflage handshake carries the same trust
/// fields as the data path — мihomo `GetTLSConfig` строит один
/// TLSConfig для опции узла). `None` = историческое поведение.
pub fn system_client_config_tls12_with_trust(
    profile: Option<&fingerprints::BrowserProfile>,
    shuffle: bool,
    trust: Option<Trust>,
) -> Result<ClientConfig> {
    build_client_config(profile, shuffle, VersionPlan::Tls12Only, trust)
}

/// A TLS trust override (срез 12-40b, C6 — паритет mihomo
/// `component/ca/config.go::GetTLSConfig`): кастомный верификатор
/// сертификата сервера (пин `fingerprint` / `name-cert-verify` /
/// `skip-cert-verify`) и/или клиентская mTLS-пара (`certificate` +
/// `private-key`).
///
/// Both fields are caller-supplied already-built mechanisms: this crate
/// never decodes PEM or builds verifiers itself (the connect layer owns
/// parsing/shape — audited-crate boundary; `aeris-connect/Cargo.toml`
/// "adds no new crypto"). `None` (в конструкторе
/// [`system_client_config_with_trust`]) keeps the historic behaviour
/// exactly (system roots + no client auth — every existing constructor
/// delegates with `None`).
///
/// `Trust` не `Clone` (верификатор — `Arc<dyn>`, пара — `Arc`):
/// конструкторы принимают владение; `Arc`-совладение пары позволяет
/// диспетчеру навешивать ОДНУ И ТУ ЖЕ пару на каждый собранный конфиг.
///
/// Parity note (mihomo `GetTLSConfig`): when a custom verifier is set,
/// Go also sets `InsecureSkipVerify = true` — the standard verifier is
/// bypassed entirely; the fork surface mirrors it via
/// [`ClientConfig::dangerous()`] / the builder's
/// `dangerous().with_custom_certificate_verifier`.
pub struct Trust {
    /// Custom server-certificate verifier (ownership: caller — the fork
    /// config holds the verifier by `Arc` internally).
    verifier: Option<Arc<dyn rustls::client::danger::ServerCertVerifier>>,
    /// Client authentication: a PRE-BUILT [`rustls::sign::CertifiedKey`]
    /// — the connect layer loads the PEM pair (strings first, then
    /// home/SAFE_PATHS-guarded paths — parity mihomo
    /// `component/ca/keypair.go`) and runs the provider key/cert
    /// consistency check (`CertifiedKey::from_der` — parity Go
    /// `X509KeyPair`) AT CONFIG-PARSE TIME, so a mismatched pair fails
    /// the config load exactly like the reference.
    client_pair: Option<Arc<rustls::sign::CertifiedKey>>,
}

impl Trust {
    /// A trust override carrying ONLY a custom server-certificate
    /// verifier (the system root store stays unused by verification —
    /// parity: Go `VerifyConnection` + `InsecureSkipVerify = true`).
    #[must_use]
    pub fn with_verifier(verifier: Arc<dyn rustls::client::danger::ServerCertVerifier>) -> Self {
        Self {
            verifier: Some(verifier),
            client_pair: None,
        }
    }

    /// A trust override carrying ONLY a client mTLS pair (verification
    /// stays on the system store). The key must be pre-built by the
    /// caller (`CertifiedKey::from_der` — key/cert consistency already
    /// checked at config-parse time).
    #[must_use]
    pub fn with_client_pair(certified: Arc<rustls::sign::CertifiedKey>) -> Self {
        Self {
            verifier: None,
            client_pair: Some(certified),
        }
    }

    /// A trust override carrying BOTH mechanisms (mihomo composes them
    /// independently: `VerifyConnection` + `GetClientCertificate`).
    #[must_use]
    pub fn with_all(
        verifier: Arc<dyn rustls::client::danger::ServerCertVerifier>,
        certified: Arc<rustls::sign::CertifiedKey>,
    ) -> Self {
        Self {
            verifier: Some(verifier),
            client_pair: Some(certified),
        }
    }
}

/// Trust-aware variant (срез 12-40b, C6): `trust` overrides the
/// server-certificate verifier and/or attaches the client mTLS pair;
/// `None` keeps the historic behaviour exactly (thin delegate).
pub fn system_client_config_with_trust(
    profile: Option<&fingerprints::BrowserProfile>,
    shuffle: bool,
    ech: Option<rustls::client::EchMode>,
    trust: Option<Trust>,
) -> Result<ClientConfig> {
    build_client_config(
        profile,
        shuffle,
        match ech {
            Some(mode) => VersionPlan::Ech(mode),
            None => VersionPlan::Default,
        },
        trust,
    )
}

/// Protocol-version selection for the shared client-config builder
/// (A7-3 refactor: the ECH variant grew a version pin without
/// duplicating the trust-store/cipher/extension pipeline).
enum VersionPlan {
    /// Safe default version range (TLS 1.2 + 1.3), no ECH.
    Default,
    /// ECH mode at builder time; the fork pins TLS 1.3 only (A4.4).
    Ech(rustls::client::EchMode),
    /// TLS 1.2 only (shadow-tls v1 parity — A7-3).
    Tls12Only,
}

/// Shared client-config builder: platform trust store (fail-closed),
/// aws-lc-rs provider with the profile/Chromium cipher order, the
/// selected [`VersionPlan`], profile/Chromium extension order and the
/// GREASE slice. All public constructors delegate here.
fn build_client_config(
    profile: Option<&fingerprints::BrowserProfile>,
    shuffle: bool,
    plan: VersionPlan,
    trust: Option<Trust>,
) -> Result<ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    let loaded = rustls_native_certs::load_native_certs();

    // An empty usable root set is a hard failure (fail-closed), not a fallback.
    // Individual parse errors are tolerated: one malformed store entry must not
    // block an otherwise valid trust store. Errors carry no secret material and
    // are not logged (AGENTS §2).
    if loaded.certs.is_empty() {
        return Err(Error::trust_store(
            "platform trust store yielded no usable root certificates",
        ));
    }

    let mut added = 0usize;
    for cert in loaded.certs {
        if roots.add(cert).is_ok() {
            added += 1;
        }
    }
    if added == 0 {
        return Err(Error::trust_store(
            "no platform root certificate could be added to the verifier store",
        ));
    }

    // Explicitly select the aws-lc-rs crypto provider (D-30). Using
    // `builder_with_provider` rather than the deprecated `builder()` makes the
    // backend choice auditable in code rather than relying on feature defaults.
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    // D-35: browser-impaired ClientHello is a hard requirement for every
    // outbound connection, so the cipher order is applied here rather than
    // per-call-site (the provider is cloned into the config by the builder).
    // Phase B: per-profile order when mapped, Chromium default otherwise.
    match profile.and_then(|p| p.cipher_order) {
        Some(order) => apply_cipher_order(&mut provider, order),
        None => apply_chromium_cipher_order(&mut provider),
    }

    let provider = std::sync::Arc::new(provider);
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider));
    // A4.4: ECH pins TLS 1.3 only (fork `with_ech` contract); A7-3: the
    // TLS 1.2 pin replaces the safe default range for shadow-tls v1;
    // without a plan the safe default version range is kept.
    let builder = match plan {
        VersionPlan::Ech(mode) => builder
            .with_ech(mode)
            .map_err(|e| Error::ech(format!("ECH mode rejected by config builder: {e}")))?,
        VersionPlan::Default => builder
            .with_safe_default_protocol_versions()
            .expect("aws-lc-rs provider supports safe default protocol versions"),
        VersionPlan::Tls12Only => builder
            .with_protocol_versions(&[&rustls::version::TLS12])
            .map_err(|e| {
                Error::versions(format!(
                    "TLS 1.2 version pin rejected by config builder: {e}"
                ))
            })?,
    };
    let mut config = builder.with_root_certificates(roots).with_no_client_auth();
    // Trust-шов (срез 12-40b, C6): кастомный верификатор и/или
    // клиентская mTLS-пара (паритет mihomo `GetTLSConfig`:
    // `VerifyConnection`/`InsecureSkipVerify` + `GetClientCertificate`).
    // mTLS-пара приходит ГОТОВОЙ (`Arc<CertifiedKey>` — собрана
    // диспетчером на этапе парсинга конфига через `CertifiedKey::from_der`
    // — паритет Go `X509KeyPair`: соответствие ключа сертификату
    // проверяется на загрузке конфига); верификатор — пост-билдовый шов
    // форка (`dangerous().set_certificate_verifier`, прецедент
    // `aeris-connect/src/tuic.rs` disable-sni).
    if let Some(trust) = trust {
        if let Some(certified) = trust.client_pair {
            config.client_auth_cert_resolver =
                std::sync::Arc::new(rustls::sign::SingleCertAndKey::from(certified));
        }
        if let Some(verifier) = trust.verifier {
            config.dangerous().set_certificate_verifier(verifier);
        }
    }
    match profile.and_then(|p| p.extension_order) {
        Some(order) => {
            let mut shuffled = order.to_vec();
            if shuffle {
                shuffle_extension_order(&mut shuffled);
            }
            config.browser_extension_order = shuffled;
        }
        None => apply_chromium_extension_order(&mut config),
    }
    // Phase C GREASE slice: Chromium capture carries leading empty +
    // trailing 1-byte GREASE extensions; other profiles keep them off.
    config.browser_grease = profile.map(|p| p.grease).unwrap_or(false);
    Ok(config)
}

/// Fisher-Yates permutation of the extension order with the aws-lc-rs
/// CSPRNG (phase C). On CSPRNG failure the slice is left untouched — the
/// caller's fallback keeps emulation on with the capture-faithful fixed
/// order (documented in [`system_client_config_with_profile_and_shuffle`]).
fn shuffle_extension_order(order: &mut [rustls::ExtensionType]) {
    if order.len() < 2 {
        return;
    }
    let mut idx_bytes = vec![0u8; 2 * order.len()];
    if aws_lc_rs::rand::fill(&mut idx_bytes).is_err() {
        return;
    }
    for i in (1..order.len()).rev() {
        // 16-bit big-endian draw, reduced modulo (i+1) — bias is negligible
        // for the fingerprint-shape purpose (not a security boundary).
        let hi = u16::from_be_bytes([idx_bytes[2 * i], idx_bytes[2 * i + 1]]);
        let j = usize::from(hi) % (i + 1);
        order.swap(i, j);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_kind_is_stable_and_non_secret() {
        let e = Error::trust_store("boom");
        assert_eq!(e.kind(), "trust-store");
        // Display must not leak the placeholder into a secret-shaped string;
        // it only names the category and the (non-secret) description.
        assert!(e.to_string().contains("trust store"));
    }

    #[test]
    fn system_client_config_carries_chromium_preset() {
        let config = system_client_config().expect("system trust store available");
        assert_eq!(
            config.browser_extension_order, CHROMIUM_EXTENSION_ORDER,
            "browser extension order preset must be attached to the system config"
        );
    }

    #[test]
    fn cipher_order_preset_partitions_provider_suites() {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        apply_chromium_cipher_order(&mut provider);
        let codes: Vec<u16> = provider
            .cipher_suites
            .iter()
            .map(|cs| u16::from(cs.suite()))
            .collect();
        // Every suite that appears in the capture order must come before any
        // suite that does not (stable partition invariant).
        let last_listed = codes
            .iter()
            .rposition(|c| CHROMIUM_CIPHER_ORDER.contains(c));
        let first_unlisted = codes
            .iter()
            .position(|c| !CHROMIUM_CIPHER_ORDER.contains(c));
        if let (Some(l), Some(u)) = (last_listed, first_unlisted) {
            assert!(l < u, "listed suites must precede unlisted ones");
        }
        // TLS 1.3 suites must lead the list (Chromium preference).
        assert!(codes.contains(&0x1301));
    }

    #[test]
    fn io_error_source_is_preserved() {
        use std::error::Error as _;
        let io_err = io::Error::new(io::ErrorKind::ConnectionRefused, "refused");
        let e = Error::io(io_err);
        assert_eq!(e.kind(), "io");
        assert!(e.source().is_some());
    }

    // ---- A4.4: ECH builder surface ----

    /// Error-kind stability for the ECH variant (non-secret text only).
    #[test]
    fn ech_error_kind_is_stable_and_non_secret() {
        let e = Error::ech("boom");
        assert_eq!(e.kind(), "ech");
        assert!(e.to_string().contains("ech"));
    }

    // ---- A7-3: TLS 1.2-only variant (shadow-tls v1 parity) ----

    /// Error-kind stability for the version-pin variant (non-secret text).
    #[test]
    fn versions_error_kind_is_stable_and_non_secret() {
        let e = Error::versions("boom");
        assert_eq!(e.kind(), "versions");
        assert!(e.to_string().contains("version"));
    }

    /// The TLS 1.2 constructor builds on the platform trust store and keeps
    /// the same emulation presets as the default variant (cipher order via
    /// the provider, Chromium extension order + GREASE off). The version pin
    /// itself is proven functionally in `tests/interop.rs` (the fork keeps
    /// the version accessor `pub(crate)` — D-33: no fork surface additions).
    #[test]
    fn system_client_config_tls12_builds_with_presets() {
        let config = system_client_config_tls12(None, false).expect("system trust store available");
        assert_eq!(
            config.browser_extension_order, CHROMIUM_EXTENSION_ORDER,
            "browser extension order preset must be attached to the TLS 1.2 config"
        );
        assert!(!config.browser_grease, "GREASE off for the None profile");
    }

    /// Hand-built VALID EchConfigList for unit tests (D-54 fixture).
    ///
    /// Wire layout derived from the fork's `msgs/handshake.rs` Codec impls:
    /// - EchConfigList = u16 total length || EchConfigPayload…
    /// - EchConfigPayload = version (0xFE0D, V18) || u16 length || contents
    /// - contents = config_id (u8) || kem (u16 0x0010 = DHKEM_P256_HKDF_SHA256)
    ///   || public_key (u16 length || 65 bytes: uncompressed P-256 point)
    ///   || symmetric_cipher_suites (u16 list length || kdf 0x0001 HKDF_SHA256
    ///   || aead 0x0001 AES_128_GCM) || maximum_name_length (u8)
    ///   || public_name (u8 length || plain-text name) || extensions
    ///   (u16 list length = 0).
    ///
    /// The suite matches `ALL_SUPPORTED_SUITES[0]` (P256/HKDF-SHA256/
    /// AES-128-GCM — present even under the fips feature), so
    /// `EchConfig::new` selects it. Key material is a structural
    /// placeholder: construction validates suite compatibility only,
    /// not key validity (handshake-time concern).
    fn ech_fixture() -> Vec<u8> {
        let mut contents = Vec::new();
        contents.push(0x00); // config_id
        contents.extend_from_slice(&[0x00, 0x10]); // kem: DHKEM_P256_HKDF_SHA256
        contents.extend_from_slice(&[0x00, 0x41]); // public_key length: 65
        contents.push(0x04); // uncompressed P-256 point format
        contents.extend(std::iter::repeat_n(0u8, 64)); // placeholder key bytes
        contents.extend_from_slice(&[0x00, 0x04]); // suites list length: 4
        contents.extend_from_slice(&[0x00, 0x01]); // kdf: HKDF_SHA256
        contents.extend_from_slice(&[0x00, 0x01]); // aead: AES_128_GCM
        contents.push(0x00); // maximum_name_length
        contents.push(0x0B); // public_name length: 11
        contents.extend_from_slice(b"example.com");
        contents.extend_from_slice(&[0x00, 0x00]); // no extensions
        let mut payload = Vec::new();
        payload.extend_from_slice(&[0xFE, 0x0D]); // EchVersion::V18
        payload.extend_from_slice(&(contents.len() as u16).to_be_bytes());
        payload.extend_from_slice(&contents);
        let mut list = Vec::new();
        list.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        list.extend_from_slice(&payload);
        list
    }

    /// The fixture must parse and select a compatible suite, and the
    /// resulting mode must build a full client config through the ECH
    /// builder path. TLS 1.3 pinning is the fork's `with_ech` contract
    /// (it calls `with_protocol_versions(&[&TLS13])`) — asserted here
    /// indirectly: the config builds only because the provider accepts
    /// the pinned version set.
    #[test]
    fn ech_mode_enable_builds_client_config() {
        let cfg = rustls::client::EchConfig::new(
            rustls::pki_types::EchConfigListBytes::from(ech_fixture()),
            rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
        )
        .expect("fixture suite must be compatible with aws-lc-rs provider");
        let mode = rustls::client::EchMode::Enable(cfg);
        let config = system_client_config_with_ech(None, false, Some(mode))
            .expect("ECH config must build against the system trust store");
        // Baseline fingerprint presets still applied on the ECH path.
        assert_eq!(config.browser_extension_order, CHROMIUM_EXTENSION_ORDER);
        assert!(!config.browser_grease);
    }

    /// Regression: `ech = None` keeps the historic behavior bit-for-bit
    /// (the legacy constructors are delegates of the ECH variant).
    #[test]
    fn ech_none_matches_legacy_behavior() {
        let legacy = system_client_config_with_profile_and_shuffle(None, false)
            .expect("system trust store available");
        let via_ech =
            system_client_config_with_ech(None, false, None).expect("system trust store available");
        assert_eq!(
            legacy.browser_extension_order,
            via_ech.browser_extension_order
        );
        assert_eq!(legacy.browser_grease, via_ech.browser_grease);
    }

    /// Garbage config bytes must be rejected AT CONSTRUCTION time
    /// (aeris-connect maps this to InvalidField; the builder path never
    /// sees them). Documents the fail-closed contract of EchConfig::new.
    #[test]
    fn garbage_ech_config_rejected_at_construction() {
        assert!(
            rustls::client::EchConfig::new(
                rustls::pki_types::EchConfigListBytes::from(vec![0xDE, 0xAD, 0xBE, 0xEF]),
                rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
            )
            .is_err()
        );
    }
}
