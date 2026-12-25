//! DownloadSettings orchestration: separate HTTP client for downlink in
//! stream-up mode (D-32 stage 5, sub-item 2).
//!
//! Mirrors Xray `splithttp/dialer.go` lines 351–380: when `DownloadSettings`
//! is present, a second `httpClient`/`xmuxClient` is created for the download
//! stream (separate TLS context, destination, ALPN). Mode resolution
//! (delegated to `aeris_xhttp::effective_mode`, identical to Xray `dialer.go`
//! and Mihomo `EffectiveMode`): `""`/`auto` → `packet-up`; with REALITY
//! present → `stream-one`, or `stream-up` when `DownloadSettings` is also
//! present (download settings alone do NOT switch the mode).
//!
//! Mode resolution logic is delegated to [`aeris_xhttp::effective_mode`]
//! (already unit-tested in `aeris-xhttp/src/mode.rs`). This module is pure
//! wiring: it constructs the dual clients and exposes them.

use aeris_xhttp::{Error, Mode, PreparedRequest, RequestTarget, XHttpSettings};

use crate::client::{HttpClient, HttpClientConfig};
use crate::xmux::{XmuxConfig, XmuxManager};

/// DownloadSettings configuration (separate TLS context, ALPN, XMUX pool).
#[derive(Debug, Clone)]
pub struct DownloadSettingsConfig {
    /// ALPN protocols for the downlink connection.
    pub alpn: Vec<String>,
    /// Server name for TLS SNI override (None = derive from destination host).
    pub server_name: Option<String>,
    /// Request timeout in seconds.
    pub timeout_secs: Option<u64>,
    /// XMUX configuration for the downlink pool.
    pub xmux_config: XmuxConfig,
}

/// Orchestrator for stream-up mode: manages uplink and downlink clients
/// separately when `downloadSettings` is configured.
pub struct DownloadOrchestrator {
    settings: XHttpSettings,
    uplink_client: HttpClient,
    downlink_client: Option<HttpClient>,
    uplink_xmux: XmuxManager,
    downlink_xmux: Option<XmuxManager>,
}

impl DownloadOrchestrator {
    /// Create a new orchestrator from settings and optional download config.
    ///
    /// If `download_settings` is present, creates a separate downlink client
    /// with its own TLS context and XMUX pool.
    pub fn new(
        settings: XHttpSettings,
        download_settings: Option<&DownloadSettingsConfig>,
        uplink_xmux_config: XmuxConfig,
    ) -> Result<Self, Error> {
        // Uplink client (default TLS config).
        let uplink_client = HttpClient::new(HttpClientConfig::default())?;
        let uplink_xmux = XmuxManager::new(uplink_xmux_config)?;

        // Downlink client (if downloadSettings present).
        let (downlink_client, downlink_xmux) = if let Some(ds) = download_settings {
            let ds_config = HttpClientConfig {
                alpn: ds.alpn.clone(),
                server_name: ds.server_name.clone(),
                timeout_secs: ds.timeout_secs,
                // Phase B interim: download settings carry no fingerprint
                // name yet; the Chromium h2 SETTINGS set applies.
                fingerprint: None,
            };
            let client = HttpClient::new(ds_config)?;
            let xmux = XmuxManager::new(ds.xmux_config.clone())?;
            (Some(client), Some(xmux))
        } else {
            (None, None)
        };

        Ok(Self {
            settings,
            uplink_client,
            downlink_client,
            uplink_xmux,
            downlink_xmux,
        })
    }

    /// Resolve the effective mode for this orchestrator.
    ///
    /// Mirrors Xray `dialer.go` mode resolution:
    /// - `""`/`auto` → `packet-up`, unless REALITY is present → `stream-one`
    ///   (or `stream-up` when `downloadSettings` is also present).
    /// - Explicit modes pass through.
    pub fn effective_mode(&self, has_reality: bool) -> Result<Mode, Error> {
        self.settings
            .effective_mode(has_reality, self.downlink_client.is_some())
    }

    /// Get the uplink client (for POST requests).
    pub fn uplink_client(&self) -> &HttpClient {
        &self.uplink_client
    }

    /// Get the downlink client (for GET requests, if downloadSettings present).
    pub fn downlink_client(&self) -> Option<&HttpClient> {
        self.downlink_client.as_ref()
    }

    /// Get the uplink XMUX manager.
    pub fn uplink_xmux(&self) -> &XmuxManager {
        &self.uplink_xmux
    }

    /// Get the downlink XMUX manager (if downloadSettings present).
    pub fn downlink_xmux(&self) -> Option<&XmuxManager> {
        self.downlink_xmux.as_ref()
    }

    /// Execute an uplink request with XMUX concurrency bounds.
    ///
    /// Acquires a permit from the uplink XMUX pool, executes the request
    /// via the uplink client, and releases the permit (regardless of
    /// success/failure). Returns `PoolExhausted` if the pool is full.
    pub async fn execute_uplink(
        &self,
        prepared: &PreparedRequest,
        target: &RequestTarget,
    ) -> Result<Vec<u8>, Error> {
        let permit = self.uplink_xmux.acquire().await?;
        let result = self.uplink_client.execute(prepared, target).await;
        permit.release(&self.uplink_xmux);
        result
    }

    /// Execute a downlink request with XMUX concurrency bounds.
    ///
    /// Requires `downloadSettings` to be present. Acquires a permit from
    /// the downlink XMUX pool, executes the request via the downlink
    /// client, and releases the permit. Returns `StreamNotSupported` if
    /// `downloadSettings` is absent.
    pub async fn execute_downlink(
        &self,
        prepared: &PreparedRequest,
        target: &RequestTarget,
    ) -> Result<Vec<u8>, Error> {
        let (client, xmux) = match (&self.downlink_client, &self.downlink_xmux) {
            (Some(c), Some(x)) => (c, x),
            _ => return Err(Error::StreamNotSupported),
        };
        let permit = xmux.acquire().await?;
        let result = client.execute(prepared, target).await;
        permit.release(xmux);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aeris_xhttp::{BodyKind, Range, XHttpOptions};

    fn unlimited() -> Range {
        Range { from: 0, to: 0 }
    }

    fn xmux_unlimited() -> XmuxConfig {
        XmuxConfig {
            max_concurrency: unlimited(),
            max_connections: unlimited(),
            c_max_reuse_times: unlimited(),
            h_max_request_times: unlimited(),
            h_max_reusable_secs: unlimited(),
            h_keep_alive_period: 0,
        }
    }

    fn settings(mode: &str) -> XHttpSettings {
        XHttpSettings::try_new(&XHttpOptions {
            mode: mode.to_string(),
            path: "/xhttp".to_string(),
            ..Default::default()
        })
        .expect("valid settings")
    }

    fn prepared() -> PreparedRequest {
        PreparedRequest {
            method: "GET".to_string(),
            path: "/xhttp/SESS".to_string(),
            query: vec![],
            headers: vec![],
            cookies: vec![],
            body: BodyKind::Empty,
        }
    }

    /// Loopback target on a closed port: the TCP connect is refused locally
    /// (no real network involved), so `execute` fails fast with Transport.
    fn unreachable_target() -> RequestTarget {
        RequestTarget {
            scheme: "https".to_string(),
            host: "127.0.0.1:1".to_string(),
        }
    }

    fn download_config() -> DownloadSettingsConfig {
        DownloadSettingsConfig {
            alpn: vec!["h2".to_string()],
            server_name: None,
            timeout_secs: Some(5),
            xmux_config: xmux_unlimited(),
        }
    }

    /// D-54 б3: without `downloadSettings` the orchestrator builds only the
    /// uplink side; the downlink accessors are None.
    #[test]
    fn orchestrator_without_download_settings_has_no_downlink() {
        let orch =
            DownloadOrchestrator::new(settings(""), None, xmux_unlimited()).expect("orchestrator");
        assert!(orch.downlink_client().is_none());
        assert!(orch.downlink_xmux().is_none());
        // Uplink side is always present.
        let _ = orch.uplink_client();
        let _ = orch.uplink_xmux();
    }

    /// D-54 б3: with `downloadSettings` both downlink clients exist (its own
    /// TLS context + XMUX pool).
    #[test]
    fn orchestrator_with_download_settings_builds_downlink_clients() {
        let ds = download_config();
        let orch = DownloadOrchestrator::new(settings("stream-up"), Some(&ds), xmux_unlimited())
            .expect("orchestrator with download settings");
        assert!(orch.downlink_client().is_some());
        assert!(orch.downlink_xmux().is_some());
    }

    /// D-54 б3: mode resolution delegates to `aeris_xhttp::effective_mode` —
    /// download settings only switch the auto mode when REALITY is present
    /// (reference semantics, see the module docs).
    #[test]
    fn effective_mode_delegates_resolution() {
        let ds = download_config();
        // Auto, no reality, no download settings → packet-up.
        let orch =
            DownloadOrchestrator::new(settings(""), None, xmux_unlimited()).expect("orchestrator");
        assert_eq!(orch.effective_mode(false).unwrap(), Mode::PacketUp);
        // Auto + reality → stream-one.
        assert_eq!(orch.effective_mode(true).unwrap(), Mode::StreamOne);
        // Auto + download settings but no reality → still packet-up.
        let orch_dl = DownloadOrchestrator::new(settings(""), Some(&ds), xmux_unlimited())
            .expect("orchestrator with download settings");
        assert_eq!(orch_dl.effective_mode(false).unwrap(), Mode::PacketUp);
        // Auto + reality + download settings → stream-up.
        assert_eq!(orch_dl.effective_mode(true).unwrap(), Mode::StreamUp);
        // Explicit modes pass through.
        let orch_so = DownloadOrchestrator::new(settings("stream-one"), None, xmux_unlimited())
            .expect("orchestrator");
        assert_eq!(orch_so.effective_mode(false).unwrap(), Mode::StreamOne);
    }

    /// D-54 б3: fail-closed construction — an invalid uplink XMUX range and
    /// an invalid download server name are rejected at `new`.
    #[test]
    fn invalid_config_rejected_at_construction() {
        let bad_xmux = XmuxConfig {
            max_concurrency: Range { from: 5, to: 1 }, // from > to
            ..xmux_unlimited()
        };
        assert!(DownloadOrchestrator::new(settings(""), None, bad_xmux).is_err());

        let bad_ds = DownloadSettingsConfig {
            server_name: Some(String::new()), // not a valid ServerName
            ..download_config()
        };
        assert!(DownloadOrchestrator::new(settings(""), Some(&bad_ds), xmux_unlimited()).is_err());

        let bad_dl_xmux = DownloadSettingsConfig {
            xmux_config: XmuxConfig {
                max_connections: Range { from: 3, to: 1 },
                ..xmux_unlimited()
            },
            ..download_config()
        };
        assert!(
            DownloadOrchestrator::new(settings(""), Some(&bad_dl_xmux), xmux_unlimited()).is_err()
        );
    }

    /// D-54 б3: `execute_downlink` without `downloadSettings` fails closed
    /// with StreamNotSupported (no pool acquire, no I/O).
    #[tokio::test]
    async fn execute_downlink_without_download_settings_rejected() {
        let orch =
            DownloadOrchestrator::new(settings(""), None, xmux_unlimited()).expect("orchestrator");
        let err = orch
            .execute_downlink(&prepared(), &unreachable_target())
            .await
            .unwrap_err();
        assert_eq!(err, Error::StreamNotSupported);
    }

    /// D-54 б3: `execute_uplink` runs the request through the uplink client
    /// (unreachable loopback target → Transport) and still releases the
    /// concurrency permit on the error path: with max_concurrency=1 a second
    /// execute acquires successfully (would hang if the slot leaked).
    #[tokio::test]
    async fn execute_uplink_releases_permit_on_error() {
        let cfg = XmuxConfig {
            max_concurrency: Range { from: 1, to: 1 },
            ..xmux_unlimited()
        };
        let orch = DownloadOrchestrator::new(settings(""), None, cfg).expect("orchestrator");
        let err = orch
            .execute_uplink(&prepared(), &unreachable_target())
            .await
            .unwrap_err();
        assert_eq!(err, Error::Transport);
        // Slot freed by the first release → the second acquire succeeds.
        let err2 = orch
            .execute_uplink(&prepared(), &unreachable_target())
            .await
            .unwrap_err();
        assert_eq!(err2, Error::Transport);
    }

    /// D-54 б3: `execute_downlink` with `downloadSettings` acquires from the
    /// DOWNLINK pool and executes through the downlink client (same error
    /// path as the uplink variant).
    #[tokio::test]
    async fn execute_downlink_with_settings_runs() {
        let ds = download_config();
        let orch = DownloadOrchestrator::new(settings("stream-up"), Some(&ds), xmux_unlimited())
            .expect("orchestrator with download settings");
        let err = orch
            .execute_downlink(&prepared(), &unreachable_target())
            .await
            .unwrap_err();
        assert_eq!(err, Error::Transport);
    }
}
