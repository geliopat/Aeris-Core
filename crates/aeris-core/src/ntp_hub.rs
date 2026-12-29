//! 11-6 — the NTP runtime hub: the document `ntp:` section → typed
//! settings → `NtpServiceConfig` → the `aeris_ntp::service::spawn`
//! composition seam (D-45; the CFG-01 structural form rides
//! aeris-config, this slice wires the consumption side).
//!
//! # Shape
//!
//! - [`NtpSettings::from_document`] — the config factory over the
//!   checked `ntp:` section with the reference defaults (pinned Mihomo
//!   `DefaultRawConfig().NTP`, config/config.go: server
//!   `time.apple.com`, port 123, interval 30 minutes; enable /
//!   write-to-system false; dialer-proxy "");
//! - [`NtpSettings::service_config`] — the typed mapping onto
//!   [`NtpServiceConfig`] over a resolved address (the interval passes
//!   through verbatim; 0 disables at spawn — the service guard);
//! - [`spawn_ntp`] — the composition into [`aeris_ntp::spawn`] behind
//!   the enable gate (the parity `updateNTP`: disabled → no service,
//!   hub/executor/executor.go).
//!
//! # Boundaries
//!
//! - The document `server` is a HOSTNAME; the service consumes a
//!   resolved [`SocketAddr`]. Name resolution + the handle ownership /
//!   recreation cycle (mihomo `updateNTP` ReCreate on every config
//!   change, the disable branch stopping the previous service) ride
//!   stage 12 (the service runtime — план-риск #5: no service/CLI in
//!   stage 11). This slice delivers the factory + the composition
//!   seam; the caller (этап-12) owns the resolution and the handle.
//! - `dialer-proxy` and `write-to-system` are parsed and stored with a
//!   deferral (the aeris-ntp documented divergences: routing the query
//!   through a proxy needs the routing infrastructure, elevation +
//!   system mutation belong to the service runtime; D-45 parse+store
//!   discipline).
//! - The hub is fail-closed standalone (the `tun_command` precedent):
//!   it re-checks the value types itself and never assumes the
//!   structural gate ran — the gate and the hub accept the same shapes
//!   (aeris-config `ntp:` check) and report the same qualified field
//!   paths.
//! - No live spawn in this module's tests: the service's exchange
//!   deadline (5 seconds × 3 attempts per update) would make them
//!   slow and environment-dependent; the spawn semantics are pinned
//!   in aeris-ntp (service.rs tests), here the None paths (the enable
//!   gate + the interval guard) are hermetic.
//!
//! # Failure discipline
//!
//! - Typed errors carrying field paths only — never profile values
//!   (the DIAGNOSTICS discipline; the `aeris_config::Error` format is
//!   the pattern).
//! - Determinism (D-54): no randomness, no clock, no I/O in the
//!   factory — the same document always yields the same settings.

use std::fmt;
use std::net::SocketAddr;

use aeris_config::ConfigDocument;
use aeris_ntp::{NtpHandle, NtpServiceConfig};
use serde_json::{Map, Value};

/// Reference default (pinned Mihomo `DefaultRawConfig().NTP.Server`).
const DEFAULT_SERVER: &str = "time.apple.com";
/// Reference default (pinned Mihomo `DefaultRawConfig().NTP.Port`).
const DEFAULT_PORT: u16 = 123;
/// Reference default (pinned Mihomo `DefaultRawConfig().NTP.Interval`,
/// minutes — the service consumes minutes, parity
/// `time.Duration(c.Interval) * time.Minute`).
const DEFAULT_INTERVAL_MINUTES: u64 = 30;

/// Hub failure — typed and value-free: the variant carries the field
/// path only, never the supplied value (the DIAGNOSTICS discipline).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NtpHubError {
    /// A section value failed the typed read (field path only).
    Field(&'static str),
}

impl fmt::Display for NtpHubError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Field(path) => write!(f, "invalid structure at {path}"),
        }
    }
}

impl std::error::Error for NtpHubError {}

/// The typed `ntp:` settings mirror (the pinned `RawNTP` field set with
/// the reference defaults resolved). Public fields: a plain data mirror
/// for the stage-12 composition (the caller reads the deferred fields
/// `dialer_proxy`/`write_to_system` when its runtime lands).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtpSettings {
    /// `enable` — the service gate (the parity `updateNTP`: disabled →
    /// no service).
    pub enable: bool,
    /// `server` — the NTP server HOSTNAME (the stage-12 caller resolves
    /// it to the address the service consumes).
    pub server: String,
    /// `port` — the NTP server port (1..=65_535).
    pub port: u16,
    /// `interval` in minutes; 0 disables the service at spawn (the
    /// parity guard).
    pub interval_minutes: u64,
    /// `dialer-proxy` — deferred (the aeris-ntp documented divergence:
    /// the routing infrastructure owns it; D-45 parse+store).
    pub dialer_proxy: String,
    /// `write-to-system` — deferred (elevation + system mutation belong
    /// to the service runtime; D-45 parse+store).
    pub write_to_system: bool,
}

impl NtpSettings {
    /// The config factory: the checked `ntp:` section (or its absence —
    /// the reference defaults) onto the typed settings. Fail-closed
    /// standalone (the `tun_command` precedent): every present value
    /// carries its expected type — a null bool fails (the gate's
    /// `bool_field` precedent), while the optional string/port/interval
    /// values treat null as not set and resolve to the reference
    /// default (the same acceptance as the aeris-config `ntp:` gate).
    ///
    /// # Errors
    ///
    /// [`NtpHubError::Field`] with the qualified field path when a
    /// present value carries the wrong type or an out-of-range number
    /// (the same acceptance as the aeris-config `ntp:` gate).
    pub fn from_document(doc: &ConfigDocument) -> Result<Self, NtpHubError> {
        let section = doc.ntp_section();
        Ok(Self {
            enable: read_bool(section, "enable", "ntp.enable", false)?,
            server: read_string(section, "server", "ntp.server", DEFAULT_SERVER)?,
            port: read_port(section, "ntp.port")?,
            interval_minutes: read_interval(section, "ntp.interval")?,
            dialer_proxy: read_string(section, "dialer-proxy", "ntp.dialer-proxy", "")?,
            write_to_system: read_bool(section, "write-to-system", "ntp.write-to-system", false)?,
        })
    }

    /// The typed mapping onto the service config over a resolved
    /// address. The interval passes through verbatim (0 → the spawn
    /// guard disables the service — the parity `ReCreateNTPService`
    /// semantics); the resolved address carries the caller's name
    /// resolution (the stage-12 boundary — the module docs).
    #[must_use]
    pub fn service_config(&self, server: SocketAddr) -> NtpServiceConfig {
        NtpServiceConfig {
            server,
            interval_minutes: self.interval_minutes,
        }
    }
}

/// The composition seam: enabled settings + resolved address → the
/// running service handle; disabled settings (the parity `updateNTP`
/// else-branch) or interval 0 (the spawn guard) → `None`. The handle
/// ownership / recreation cycle (dropping the previous handle before a
/// re-spawn — mihomo `ReCreateNTPService`) rides the stage-12 caller.
///
/// # Panics
///
/// Never by itself; [`aeris_ntp::spawn`] requires a tokio runtime
/// context (the caller owns it — the stage-12 service runtime).
#[must_use = "the handle owns the service lifetime; dropping it stops the service"]
pub fn spawn_ntp(settings: &NtpSettings, server: SocketAddr) -> Option<NtpHandle> {
    if !settings.enable {
        return None;
    }
    aeris_ntp::spawn(settings.service_config(server))
}

/// Bool read: absent → `default`; a present null FAILS (the gate's
/// `bool_field` precedent — the tun/dns enable fields reject a null
/// spelling; fail-closed beats a guessed default).
fn read_bool(
    section: Option<&Map<String, Value>>,
    key: &str,
    path: &'static str,
    default: bool,
) -> Result<bool, NtpHubError> {
    match section.and_then(|section| section.get(key)) {
        None => Ok(default),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(NtpHubError::Field(path)),
    }
}

/// Optional string read: absent/null → `default`; a present value must
/// be a string (the empty string passes — the structural gate allows
/// it; the runtime dial of an empty name fails at the stage-12
/// boundary, honestly).
fn read_string(
    section: Option<&Map<String, Value>>,
    key: &str,
    path: &'static str,
    default: &str,
) -> Result<String, NtpHubError> {
    match section.and_then(|section| section.get(key)) {
        None | Some(Value::Null) => Ok(default.to_owned()),
        Some(Value::String(value)) => Ok(value.clone()),
        Some(_) => Err(NtpHubError::Field(path)),
    }
}

/// Optional port read: absent/null → the reference default; a present
/// value must be an integer in 1..=65_535 (the gate's `port` grammar).
fn read_port(section: Option<&Map<String, Value>>, path: &'static str) -> Result<u16, NtpHubError> {
    match section.and_then(|section| section.get("port")) {
        None | Some(Value::Null) => Ok(DEFAULT_PORT),
        Some(value) => {
            let number = value
                .as_u64()
                .filter(|number| (1..=65_535).contains(number))
                .ok_or(NtpHubError::Field(path))?;
            Ok(u16::try_from(number).map_err(|_| NtpHubError::Field(path))?)
        }
    }
}

/// Optional interval read: absent/null → the reference default; a
/// present value must be a non-negative integer (the gate's grammar;
/// 0 disables the service at spawn).
fn read_interval(
    section: Option<&Map<String, Value>>,
    path: &'static str,
) -> Result<u64, NtpHubError> {
    match section.and_then(|section| section.get("interval")) {
        None | Some(Value::Null) => Ok(DEFAULT_INTERVAL_MINUTES),
        Some(value) => {
            let minutes = value
                .as_i64()
                .filter(|minutes| *minutes >= 0)
                .ok_or(NtpHubError::Field(path))?;
            Ok(u64::try_from(minutes).map_err(|_| NtpHubError::Field(path))?)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document(source: &str) -> ConfigDocument {
        ConfigDocument::parse(source.to_owned()).expect("fixture parses")
    }

    fn reference_defaults() -> NtpSettings {
        NtpSettings {
            enable: false,
            server: "time.apple.com".to_owned(),
            port: 123,
            interval_minutes: 30,
            dialer_proxy: String::new(),
            write_to_system: false,
        }
    }

    #[test]
    fn empty_document_resolves_the_reference_defaults() {
        // The pinned DefaultRawConfig().NTP: enable false, server
        // time.apple.com, port 123, interval 30; dialer-proxy "";
        // write-to-system false.
        let settings = NtpSettings::from_document(&document("mode: rule\n"))
            .expect("absent section reads defaults");
        assert_eq!(settings, reference_defaults());
    }

    #[test]
    fn null_section_reads_as_defaults() {
        let settings = NtpSettings::from_document(&document("mode: rule\nntp: null\n"))
            .expect("null section reads defaults");
        assert_eq!(settings, reference_defaults());
        // Null scalar values read as not set (the optional-field policy
        // the gate documents).
        let settings = NtpSettings::from_document(&document(
            "mode: rule\nntp:\n  server: null\n  port: null\n  interval: null\n  dialer-proxy: null\n",
        ))
        .expect("null values read defaults");
        assert_eq!(settings, reference_defaults());
    }

    #[test]
    fn full_form_maps_onto_the_settings() {
        let doc = document(
            "mode: rule\nntp:\n  enable: true\n  server: time.example\n  port: 8530\n  interval: 60\n  dialer-proxy: proxy1\n  write-to-system: true\n",
        );
        // The structural gate accepts the form first (production
        // composition order).
        doc.check().expect("ntp form passes the gate");
        let settings = NtpSettings::from_document(&doc).expect("full form maps");
        assert_eq!(
            settings,
            NtpSettings {
                enable: true,
                server: "time.example".to_owned(),
                port: 8530,
                interval_minutes: 60,
                dialer_proxy: "proxy1".to_owned(),
                write_to_system: true,
            }
        );
    }

    #[test]
    fn malformed_values_fail_closed_with_paths() {
        // Fail-closed STANDALONE (the tun_command precedent): the hub
        // never assumes the gate ran — same shapes, same qualified
        // paths, no values in the diagnostics.
        for (source, expected) in [
            ("ntp:\n  enable: 1\n", "ntp.enable"),
            ("ntp:\n  enable: null\n", "ntp.enable"),
            ("ntp:\n  server: 5\n", "ntp.server"),
            ("ntp:\n  dialer-proxy: [proxy1]\n", "ntp.dialer-proxy"),
            ("ntp:\n  port: 0\n", "ntp.port"),
            ("ntp:\n  port: 65536\n", "ntp.port"),
            ("ntp:\n  port: -1\n", "ntp.port"),
            ("ntp:\n  port: 'ntp'\n", "ntp.port"),
            ("ntp:\n  interval: -1\n", "ntp.interval"),
            ("ntp:\n  interval: 0.5\n", "ntp.interval"),
            ("ntp:\n  interval: '30'\n", "ntp.interval"),
            ("ntp:\n  write-to-system: 1\n", "ntp.write-to-system"),
        ] {
            let doc = document(&format!("mode: rule\n{source}"));
            assert_eq!(
                NtpSettings::from_document(&doc),
                Err(NtpHubError::Field(expected)),
                "{source}"
            );
        }
    }

    #[test]
    fn factory_is_deterministic() {
        // D-54: the same document always yields the same settings —
        // with AND without the gate having run first (the factory is
        // pure; the gate does not mutate the document).
        let source = "mode: rule\nntp:\n  enable: true\n  server: time.example\n  interval: 60\n";
        let doc = document(source);
        let first = NtpSettings::from_document(&doc).expect("first");
        let second = NtpSettings::from_document(&doc).expect("second");
        assert_eq!(first, second);
        doc.check().expect("gate passes");
        assert_eq!(NtpSettings::from_document(&doc).expect("after gate"), first);
    }

    #[test]
    fn service_config_maps_the_interval_verbatim() {
        let doc = document("mode: rule\nntp:\n  enable: true\n  interval: 45\n");
        let settings = NtpSettings::from_document(&doc).expect("maps");
        let address = "192.0.2.1:123".parse().expect("address");
        assert_eq!(
            settings.service_config(address),
            NtpServiceConfig {
                server: address,
                interval_minutes: 45,
            }
        );
    }

    #[test]
    fn disabled_settings_spawn_no_service() {
        // The parity updateNTP else-branch: disabled → no service.
        // Hermetic: the enable gate precedes any spawn (no I/O).
        let doc = document("mode: rule\nntp:\n  enable: false\n  interval: 30\n");
        let settings = NtpSettings::from_document(&doc).expect("maps");
        let address = "192.0.2.1:123".parse().expect("address");
        assert!(spawn_ntp(&settings, address).is_none());
        // The absent-section default is disabled too.
        let settings = NtpSettings::from_document(&document("mode: rule\n")).expect("defaults");
        assert!(spawn_ntp(&settings, address).is_none());
    }

    #[test]
    fn zero_interval_disables_at_spawn() {
        // Enabled + interval 0 → the service guard returns None (the
        // parity ReCreateNTPService semantics) — hermetic: the guard
        // precedes any socket work.
        let doc = document("mode: rule\nntp:\n  enable: true\n  interval: 0\n");
        let settings = NtpSettings::from_document(&doc).expect("maps");
        let address = "192.0.2.1:123".parse().expect("address");
        assert!(spawn_ntp(&settings, address).is_none());
    }
}
