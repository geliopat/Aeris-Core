//! Live network gates for the CLI surface (D-54 б4, L-класс): the success
//! paths of `aeris resolve` and `aeris connect` need a real endpoint, so
//! they stay skipped (passing with a note) unless the matching environment
//! is configured. Never part of the default CI run.
//!
//! - `AERIS_LIVE_DOH_URL`      — DoH endpoint URL (https://host/path)
//! - `AERIS_LIVE_BOOTSTRAP_IP` — plain-DNS bootstrap server IP (port 53)
//! - `AERIS_LIVE_CONFIG`       — Clash YAML with a real VLESS node
//! - `AERIS_LIVE_PROXY`        — proxy name inside that config
//! - `AERIS_LIVE_TARGET`       — HOST:PORT destination through the node
//!
//! Secrets stay in the environment/config files; nothing here is logged.

use std::process::Command;

/// Runs one live resolve invocation and returns (exit code, stdout, stderr).
fn resolve_once(args: &[&str]) -> (Option<i32>, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_aeris-core"))
        .arg("resolve")
        .args(args)
        .output()
        .expect("run CLI");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn live_resolve_prints_answers_for_both_outcome_shapes() {
    let Ok(doh) = std::env::var("AERIS_LIVE_DOH_URL") else {
        eprintln!("skip: AERIS_LIVE_DOH_URL not set (live DoH endpoint unavailable)");
        return;
    };
    let Ok(boot) = std::env::var("AERIS_LIVE_BOOTSTRAP_IP") else {
        eprintln!("skip: AERIS_LIVE_BOOTSTRAP_IP not set (live bootstrap unavailable)");
        return;
    };

    // Success shape: a resolvable name yields answers and exit 0.
    let (code, stdout, stderr) =
        resolve_once(&["--doh", &doh, "--bootstrap", &boot, "--name", "example.com"]);
    assert_eq!(code, Some(0), "stdout: {stdout} stderr: {stderr}");
    assert!(
        stdout.contains("name=example.com") && stdout.contains("rcode=0"),
        "stdout: {stdout}"
    );

    // Failure shape: the RFC 2606 reserved ".invalid" TLD is NXDOMAIN for
    // any compliant resolver — no answers, exit 1 (the other side of the
    // rcode/answers report gate).
    let name = format!("aeris-cli-live-probe-{}.invalid", std::process::id());
    let (code, stdout, stderr) =
        resolve_once(&["--doh", &doh, "--bootstrap", &boot, "--name", &name]);
    assert_eq!(code, Some(1), "stdout: {stdout} stderr: {stderr}");
    assert!(stdout.contains(&name), "stdout: {stdout}");
}

#[test]
fn live_connect_reports_success() {
    let Ok(config) = std::env::var("AERIS_LIVE_CONFIG") else {
        eprintln!("skip: AERIS_LIVE_CONFIG not set (live node config unavailable)");
        return;
    };
    let Ok(proxy) = std::env::var("AERIS_LIVE_PROXY") else {
        eprintln!("skip: AERIS_LIVE_PROXY not set");
        return;
    };
    let Ok(target) = std::env::var("AERIS_LIVE_TARGET") else {
        eprintln!("skip: AERIS_LIVE_TARGET not set");
        return;
    };
    let output = Command::new(env!("CARGO_BIN_EXE_aeris-core"))
        .args(["connect", &config, &proxy, "--target", &target])
        .output()
        .expect("run CLI");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "live connect failed: {stderr}");
    assert!(
        String::from_utf8_lossy(&output.stdout).starts_with("Connected to proxy"),
        "unexpected stdout"
    );
    // Success is silent on stderr: no diagnostics, no leaked material.
    assert!(stderr.trim().is_empty(), "stderr on success: {stderr}");
}
