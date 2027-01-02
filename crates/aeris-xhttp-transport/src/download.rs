//! DownloadSettings orchestration: separate HTTP client for downlink in
//! stream-up mode (D-32 stage 5, sub-item 2).
//!
//! Mirrors Xray `splithttp/dialer.go` lines 351–380: when `DownloadSettings`
//! is present, a second `httpClient`/`xmuxClient` is created for the download
//! stream (separate TLS context, destination, ALPN). Mode resolution:
//! `""`/`auto` → `packet-up`, but if REALITY is present → `stream-one`, and
//! if `DownloadSettings` is present → `stream-up`.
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
                // PING-keep-alive (5а): поверхность ДОРМАНТНА (не
                // консумируется рабочим путём — download-сторона
                // сессии проводиться через aeris-connect
                // `xhttp_download_http_config`).
                h2_keep_alive: None,
                // AUD-T3B-06: окно приёма стрима — та же ДОРМАНТНАЯ
                // поверхность (рабочий download-путь — aeris-connect
                // `xhttp_download_http_config`, окно проводит там).
                h2_stream_window: None,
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
    /// - `""`/`auto` → `packet-up`, unless REALITY is present → `stream-one`,
    ///   or `downloadSettings` is present → `stream-up`.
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
