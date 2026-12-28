//! Live gates for the probe bridge (10g-4а, D-g5 / the L-gate 10d
//! pattern).
//!
//! Skip discipline (the 10d precedent): every test skips (eprintln +
//! early return, NEVER a panic/hang) unless `AERIS_ZAPRET_PROBE_LIVE`
//! is set; the nameservers ride `AERIS_ZAPRET_PROBE_DNS`
//! («host:port,host:port», default `8.8.8.8:53` — a test-only default,
//! documented). The live run is manual (ELEVATED — 10g-7); the model
//! level (the pure parts of the bridge) stays the CI gate.
//!
//! Run:
//!   $env:AERIS_ZAPRET_PROBE_LIVE = "1"; cargo test -p aeris-core --test zapret_probe_live_gates -- --nocapture

use std::net::SocketAddr;
use std::time::Duration;

use aeris_core::zapret_probe::DirectProbeTransport;
use aeris_dpi::probe::{
    ProbeKind, ProbeOutcome, ProbeRequest, ProbeTarget, ProbeTransport, classify, defaults,
};

/// The env-gated bridge helper (10d skip discipline).
fn bridge() -> Option<DirectProbeTransport> {
    if std::env::var("AERIS_ZAPRET_PROBE_LIVE").is_err() {
        return None;
    }
    let dns = std::env::var("AERIS_ZAPRET_PROBE_DNS").unwrap_or_else(|_| "8.8.8.8:53".to_owned());
    let servers: Vec<SocketAddr> = dns
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    if servers.is_empty() {
        eprintln!("skip: AERIS_ZAPRET_PROBE_DNS produced no valid servers");
        return None;
    }
    match DirectProbeTransport::with_system_trust(servers) {
        Ok(bridge) => Some(bridge),
        Err(e) => {
            eprintln!("skip: the trust store failed: {e}");
            None
        }
    }
}

/// The four D-16 targets report honestly: structural assertions on the
/// outcome shape + the observed facts via eprintln (network conditions
/// vary — the gate asserts the honesty of the shape, not reachability).
#[test]
fn live_d16_probes_report_honestly() {
    let Some(bridge) = bridge() else {
        return;
    };
    for target in ProbeTarget::d16_set() {
        // The id is captured BEFORE the target moves into the request.
        let id = target.id().to_owned();
        let request = ProbeRequest {
            target,
            kind: ProbeKind::Https,
            deep_body: false,
            timeout: Duration::from_millis(defaults::TIMEOUT_MS),
        };
        let outcome = bridge.probe(&request);
        match &outcome {
            ProbeOutcome::Success { metrics } => {
                assert!(metrics.dns_ms.is_some(), "dns_ms must be measured");
                assert!(
                    metrics.latency_ms.is_some(),
                    "latency_ms must be measured on success"
                );
                assert!(
                    metrics.http_status.is_some(),
                    "http_status must be present on success"
                );
                assert!(
                    metrics.body_bytes.is_none(),
                    "the light probe carries no body accounting"
                );
                eprintln!(
                    "{id}: status={:?} rtt={}ms dns={}ms http={}",
                    classify(&outcome, defaults::RTT_DEGRADED_MS),
                    metrics.latency_ms.unwrap_or(0),
                    metrics.dns_ms.unwrap_or(0),
                    metrics.http_status.unwrap_or(0),
                );
            }
            ProbeOutcome::Failure { phase, detail } => {
                eprintln!("{id}: failure {phase:?}: {detail}");
            }
            ProbeOutcome::Timeout { phase } => {
                eprintln!("{id}: timeout {phase:?}");
            }
        }
    }
}

/// The deep-body phase reports the body accounting (the YouTube
/// homepage parity — generate_204 carries no body; structural
/// assertions on the ok-status gate).
#[test]
fn live_deep_probe_reports_body_accounting() {
    let Some(bridge) = bridge() else {
        return;
    };
    let request = ProbeRequest {
        target: ProbeTarget::YouTube,
        kind: ProbeKind::Https,
        deep_body: true,
        timeout: Duration::from_millis(defaults::TIMEOUT_MS),
    };
    let outcome = bridge.probe(&request);
    match &outcome {
        ProbeOutcome::Success { metrics } => {
            // The deep phase runs only on an ok status (parity gate).
            let ok = metrics
                .http_status
                .is_some_and(|s| s / 100 == 2 || s == 204 || s == 301 || s == 302);
            if ok {
                assert!(
                    metrics.body_bytes.is_some(),
                    "the ok deep probe accounts the body"
                );
                assert!(
                    metrics.body_verdict.is_some(),
                    "the deep verdict is present"
                );
            }
            eprintln!(
                "youtube-deep: status={:?} body={:?} verdict={:?} rtt={}ms",
                metrics.http_status,
                metrics.body_bytes,
                metrics.body_verdict,
                metrics.latency_ms.unwrap_or(0),
            );
        }
        ProbeOutcome::Failure { phase, detail } => {
            eprintln!("youtube-deep: failure {phase:?}: {detail}");
        }
        ProbeOutcome::Timeout { phase } => {
            eprintln!("youtube-deep: timeout {phase:?}");
        }
    }
}
