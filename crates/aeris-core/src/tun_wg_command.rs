//! A8.4: the `aeris tun wg FILE PROXY` command — the CLI surface of
//! the WG tunnel bridge (owner decision 26.12, A8.4 shape).
//!
//! The command is the DIAGNOSTIC foreground run of the tunnel profile
//! (the `aeris tun plan` / `aeris connect` precedent): it reads the
//! config, resolves the named `type: wireguard` proxy through the
//! connect layer parser, starts a real Wintun device at the WG profile
//! MTU policy anchor ([`WG_TUNNEL_DEFAULT_MTU`]) and drives the
//! [`WgTunnel`](crate::tun_wg::WgTunnel) bridge loop to a graceful end.
//! The full composition root (config-driven routing, service lifecycle)
//! stays P3-E — this command never installs routes and never touches
//! the kill-switch plan.
//!
//! Grammar:
//!
//! ```text
//! aeris tun wg FILE PROXY [--duration SECS] [--device NAME]
//! ```
//!
//! - `FILE` — the config document (structural `check` gate first,
//!   fail-closed);
//! - `PROXY` — the `proxies[]` entry name; a non-wireguard entry
//!   refuses (the command is the WG surface, never a silent
//!   downgrade);
//! - `--duration SECS` — the watchdog stop (the graceful end; the
//!   stats summary rides stdout, exit 0);
//! - `--device NAME` — an explicit adapter spelling (the reuse
//!   intent of the device naming contract); absent → the AVTO scan
//!   over the live occupied-name enumeration (the
//!   [`occupied_adapter_names`](crate::tun_runtime::occupied_adapter_names)
//!   composition surface, fail-closed on enumeration failure).
//!
//! # Stop discipline
//!
//! - `--duration` fires through a detached watchdog thread (the loop
//!   stops gracefully; the stats summary prints);
//! - Ctrl-C / Ctrl-Break ride the console control handler
//!   (`console_ctrl`): the handler flips the
//!   stop handle and reports handled, so the loop drains and exits
//!   gracefully instead of the process dying mid-frame;
//! - a device refusal (no driver / no elevation) exits 1 with the
//!   typed boundary message — never a hang (D-35).
//!
//! # Initiation note (reference parity)
//!
//! The bridge TX path drains the device ring: with an idle ring (no
//! stack frames — the command installs no routes) no initiation goes
//! out. That mirrors the reference: amneziawg-go initiates on the
//! first TX packet, not on interface up. The handshake coverage of
//! this slice lives in the session/interop gates; this command proves
//! the composition plumbing end to end (config → parser → device →
//! bridge → graceful stop → summary).
//!
//! # Secrets posture
//!
//! The output carries no key material, no config content and no full
//! URLs (house diagnostics posture — the `tun plan` precedent); the
//! proxy NAME and the typed error messages ride the channels.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use aeris_config::ConfigDocument;
use aeris_tun::{DeviceStartRequest, WintunTunDevice};
use aeris_wintun::WintunLibrary;

use crate::tun_runtime::{StopHandle, SystemPause, occupied_adapter_names};
use crate::tun_wg::{WG_TUNNEL_DEFAULT_MTU, WgTunnel, WgTunnelConfig};

/// The parsed command line (usage errors refuse as fixed-shape strings
/// — the dispatcher prints them and exits 2).
struct WgArgs {
    config: PathBuf,
    proxy: String,
    duration: Option<Duration>,
    device: Option<String>,
}

/// Parse `FILE PROXY [--duration SECS] [--device NAME]` (the usage
/// surface; every refusal carries the correction hint).
fn parse_args(args: &[OsString]) -> Result<WgArgs, String> {
    let mut positional: Vec<&OsString> = Vec::new();
    let mut duration: Option<Duration> = None;
    let mut device: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].to_str().ok_or("arguments must be valid UTF-8")?;
        match arg {
            "--duration" => {
                let value = args
                    .get(i + 1)
                    .and_then(|v| v.to_str())
                    .ok_or("--duration requires a value")?;
                let secs: u64 = value
                    .parse()
                    .map_err(|_| format!("--duration must be a positive integer, got '{value}'"))?;
                if secs == 0 {
                    return Err(
                        "--duration must be positive (the graceful stop needs a window)".to_owned(),
                    );
                }
                duration = Some(Duration::from_secs(secs));
                i += 2;
            }
            "--device" => {
                let value = args
                    .get(i + 1)
                    .and_then(|v| v.to_str())
                    .ok_or("--device requires a value")?;
                if value.is_empty() {
                    return Err(
                        "--device must not be empty (absent selects the AVTO scan)".to_owned()
                    );
                }
                device = Some(value.to_owned());
                i += 2;
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown flag '{other}'"));
            }
            _ => {
                positional.push(&args[i]);
                i += 1;
            }
        }
    }
    if positional.len() != 2 {
        return Err("usage: aeris tun wg FILE PROXY [--duration SECS] [--device NAME]".to_owned());
    }
    Ok(WgArgs {
        config: PathBuf::from(positional[0]),
        proxy: positional[1].to_string_lossy().into_owned(),
        duration,
        device,
    })
}

/// Select the named `proxies[]` entry and refuse anything that is not
/// a wireguard node (the command is the WG surface — never a silent
/// downgrade to another protocol path).
fn select_wireguard_proxy<'a>(
    proxies: &'a [serde_json::Value],
    name: &str,
) -> Result<&'a serde_json::Value, String> {
    let entry = proxies
        .iter()
        .find(|p| {
            p.get("name")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|n| n == name)
        })
        .ok_or_else(|| format!("proxy not found: {name}"))?;
    match entry.get("type").and_then(serde_json::Value::as_str) {
        Some("wireguard") => Ok(entry),
        Some(other) => Err(format!(
            "proxy '{name}' is not a wireguard node (type: {other})"
        )),
        None => Err(format!("proxy '{name}' has no type")),
    }
}

/// The wintun.dll resolution source (diagnostics label only — never
/// the full path in the summary posture; the boundary errors carry it
/// when they refuse).
pub(crate) enum WintunSource {
    /// The `AERIS_WINTUN_DLL` diagnostic override (the live-gate
    /// precedent).
    Env,
    /// The deployment shape: `wintun.dll` beside the executable (the
    /// UPSTREAM-LICENSES distribution form).
    BesideExe,
    /// The loader default (search-path semantics: application
    /// directory, system directories).
    SystemDefault,
}

/// TOFU pin store root (WINTUN-SEC-1, owner decision 27.12):
/// `%LOCALAPPDATA%\Aeris\wintun` (D-28 per-user precedent). One pin per
/// load source — the beside-exe and system-default DLLs may legitimately
/// differ (versions), and each source pins what it sees. `None` when
/// LOCALAPPDATA is missing: the pinned load paths then refuse (fail-closed,
/// no silent degradation to an unpinned load).
fn wintun_pin_file(source: &str) -> Option<std::path::PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")?;
    if base.is_empty() {
        return None;
    }
    Some(
        std::path::PathBuf::from(base)
            .join("Aeris")
            .join("wintun")
            .join(format!("{source}.sha256")),
    )
}

/// Resolve the wintun library: env override → beside-exe → loader
/// default (the first hit wins; every miss falls through — a missing
/// beside-exe DLL is not an error, the deployment simply is not there).
///
/// File-based paths are TOFU-pinned (WINTUN-SEC-1, owner decision 27.12):
/// the SHA-256 of the DLL file is recorded on first trusted use and
/// compared on every subsequent load; a mismatch or an unavailable pin
/// store refuses (fail-closed). The `AERIS_WINTUN_DLL` env override stays
/// unpinned by design — it is the documented diagnostics/live-gate
/// precedent (the operator explicitly names the file).
pub(crate) fn resolve_wintun_library() -> Result<(WintunLibrary, WintunSource), String> {
    if let Some(path) = std::env::var_os("AERIS_WINTUN_DLL") {
        let library = WintunLibrary::load_from(std::path::Path::new(&path))
            .map_err(|err| format!("AERIS_WINTUN_DLL: {err}"))?;
        return Ok((library, WintunSource::Env));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let candidate = dir.join("wintun.dll");
        if candidate.exists() {
            // The file IS there: it must pass the TOFU pin (or record it
            // on first trusted use). A refusal does NOT fall through to
            // the system path — masking a broken/substituted beside-exe
            // DLL with a different version would be surprising.
            let pin = wintun_pin_file("beside-exe")
                .ok_or("wintun.dll TOFU pin store unavailable (LOCALAPPDATA missing)")?;
            let library = WintunLibrary::load_pinned(&candidate, &pin)
                .map_err(|err| format!("wintun.dll (executable directory): {err}"))?;
            return Ok((library, WintunSource::BesideExe));
        }
    }
    let pin = wintun_pin_file("system-default")
        .ok_or("wintun.dll TOFU pin store unavailable (LOCALAPPDATA missing)")?;
    let library = WintunLibrary::load_default_pinned(&pin)
        .map_err(|err| format!("wintun.dll unavailable: {err}"))?;
    Ok((library, WintunSource::SystemDefault))
}

impl WintunSource {
    pub(crate) fn label(&self) -> &'static str {
        match self {
            Self::Env => "AERIS_WINTUN_DLL",
            Self::BesideExe => "executable directory",
            Self::SystemDefault => "system search path",
        }
    }
}

/// The command entry (the dispatcher hands the arguments after
/// `tun wg`; usage errors exit 2, runtime refusals exit 1, the
/// graceful end exits 0).
pub fn run_tun_wg(args: &[OsString]) -> ExitCode {
    let parsed = match parse_args(args) {
        Ok(parsed) => parsed,
        Err(usage) => {
            eprintln!("{usage}");
            return ExitCode::from(2);
        }
    };

    // ===== The config layer (structural gate first, fail-closed) =====
    let document = match ConfigDocument::read(&parsed.config) {
        Ok(document) => document,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(1);
        }
    };
    if let Err(error) = document.check() {
        eprintln!("config check failed: {error}");
        return ExitCode::from(1);
    }
    let proxies = match document.proxies() {
        Some(proxies) if !proxies.is_empty() => proxies,
        _ => {
            eprintln!("config has no proxies");
            return ExitCode::from(1);
        }
    };
    let entry = match select_wireguard_proxy(proxies, &parsed.proxy) {
        Ok(entry) => entry,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(1);
        }
    };
    let spec = match aeris_connect::WireGuardNodeSpec::from_proxy_json(entry) {
        Ok(spec) => spec,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(1);
        }
    };

    // ===== The device layer (explicit refusal, never a hang) =====
    let (library, source) = match resolve_wintun_library() {
        Ok(resolved) => resolved,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(1);
        }
    };
    println!("wintun.dll: {}", source.label());
    // The Wintun log bridge (C.7e e-2; the single set_logger call in
    // the tun composition — C.5d wiring point): driver logs flow into
    // the kernel log channel; the guard detaches the callback on
    // every exit path (the completion discipline).
    let _wintun_log_bridge = crate::log::install_wintun_bridge(&library);
    let occupied = match occupied_adapter_names() {
        Ok(names) => names,
        Err(error) => {
            eprintln!("interface enumeration failed: {error}");
            return ExitCode::from(1);
        }
    };
    let requested = parsed.device.clone().unwrap_or_default();
    let device_name = match aeris_tun::resolve_device_name(&requested, &occupied) {
        Ok(name) => name,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(1);
        }
    };
    let request = DeviceStartRequest {
        device: device_name.clone(),
        occupied_names: occupied,
        ring_capacity: None,
    };
    let device = match WintunTunDevice::start(&library, &request, WG_TUNNEL_DEFAULT_MTU) {
        Ok(device) => device,
        Err(error) => {
            eprintln!("device start failed: {error} (elevation and the driver are required)");
            return ExitCode::from(1);
        }
    };
    println!("device: {device_name} (MTU {WG_TUNNEL_DEFAULT_MTU})");

    // ===== The stop discipline (console handler + watchdog) =====
    let stop = StopHandle::new();
    crate::console_ctrl::install_ctrl_c_stop(&stop);
    if let Some(duration) = parsed.duration {
        let stop_for_watchdog = stop.clone();
        // Detached watchdog: the process exit does not wait for it
        // (the loop owns the graceful end; the watchdog only flips
        // the handle).
        std::thread::spawn(move || {
            std::thread::sleep(duration);
            stop_for_watchdog.stop();
        });
    }

    // ===== The bridge loop (session resolution + the run) =====
    let config = WgTunnelConfig::default();
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(_) => {
            eprintln!("async runtime unavailable");
            // The device closes through RAII on drop.
            return ExitCode::from(1);
        }
    };
    // The device moves INTO connect: on the error path it drops there
    // and the RAII contract closes the adapter (documented in the
    // device module); on success the bridge loop owns it and `run`
    // closes it at the graceful end.
    let mut tunnel = match runtime.block_on(WgTunnel::connect(&spec, device, config)) {
        Ok(tunnel) => tunnel,
        Err(error) => {
            eprintln!("tunnel connect failed: {error}");
            return ExitCode::from(1);
        }
    };
    let mut pause = SystemPause::new(tunnel.config().idle_sleep_ms);
    let stats = tunnel.run(&mut pause, &stop);

    // ===== The summary (no key material, no config content) =====
    println!(
        "tunnel stopped: {} ({})",
        if stats.graceful {
            "graceful"
        } else {
            "device error"
        },
        if parsed.duration.is_some() {
            "duration"
        } else {
            "signal"
        }
    );
    println!("iterations: {}", stats.iterations);
    println!("tx frames/bytes: {} / {}", stats.tx_frames, stats.tx_bytes);
    println!("rx frames/bytes: {} / {}", stats.rx_frames, stats.rx_bytes);
    println!(
        "drops: oversize={} ring_full={}",
        stats.dropped_oversize, stats.dropped_ring_full
    );
    println!(
        "errors: send={} recv={} timer={}",
        stats.send_errors, stats.recv_errors, stats.timer_errors
    );
    if let Some(last_error) = &stats.last_error {
        println!("last error: {last_error}");
    }
    if stats.graceful {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn parse_minimal_form() {
        let args = parse_args(&os(&["config.yaml", "wg-node"])).expect("minimal");
        assert_eq!(args.config, PathBuf::from("config.yaml"));
        assert_eq!(args.proxy, "wg-node");
        assert_eq!(args.duration, None);
        assert_eq!(args.device, None);
    }

    #[test]
    fn parse_full_form() {
        let args = parse_args(&os(&[
            "config.yaml",
            "wg-node",
            "--duration",
            "30",
            "--device",
            "aeris5",
        ]))
        .expect("full");
        assert_eq!(args.duration, Some(Duration::from_secs(30)));
        assert_eq!(args.device.as_deref(), Some("aeris5"));
    }

    #[test]
    fn parse_rejects_usage_errors() {
        // No positionals.
        assert!(parse_args(&os(&[])).is_err());
        // One positional.
        assert!(parse_args(&os(&["config.yaml"])).is_err());
        // Three positionals.
        assert!(parse_args(&os(&["a", "b", "c"])).is_err());
        // Unknown flag.
        assert!(parse_args(&os(&["a", "b", "--nope"])).is_err());
        // Missing duration value.
        assert!(parse_args(&os(&["a", "b", "--duration"])).is_err());
        // Non-numeric duration.
        assert!(parse_args(&os(&["a", "b", "--duration", "x"])).is_err());
        // Zero duration (the graceful stop needs a window).
        assert!(parse_args(&os(&["a", "b", "--duration", "0"])).is_err());
        // Empty device name.
        assert!(parse_args(&os(&["a", "b", "--device", ""])).is_err());
    }

    fn proxy(name: &str, kind: &str) -> serde_json::Value {
        serde_json::json!({ "name": name, "type": kind })
    }

    #[test]
    fn select_wireguard_proxy_fail_closed() {
        let proxies = [
            proxy("wg-node", "wireguard"),
            proxy("vless-node", "vless"),
            proxy("no-type-nope", ""),
        ];
        // The wireguard entry resolves.
        let selected = select_wireguard_proxy(&proxies, "wg-node").expect("wg");
        assert_eq!(selected["name"], "wg-node");
        // Missing name refuses.
        assert!(select_wireguard_proxy(&proxies, "ghost").is_err());
        // A non-wireguard type refuses (never a silent downgrade).
        let err = select_wireguard_proxy(&proxies, "vless-node").unwrap_err();
        assert!(err.contains("not a wireguard node"), "{err}");
        // An empty type refuses.
        assert!(select_wireguard_proxy(&proxies, "no-type-nope").is_err());
    }
}
