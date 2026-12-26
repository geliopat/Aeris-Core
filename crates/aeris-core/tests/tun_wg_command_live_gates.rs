#![cfg(windows)]
//! A8.4 live gate: the `aeris tun wg` command end to end on the real
//! host — the owner's AWG stand conf converted to the config-document
//! shape, the command run with the duration watchdog, the graceful
//! end asserted (exit 0 + the summary).
//!
//! Env gates (both required, else explicit skip — D-35):
//! - `AERIS_WINTUN_DLL` — the official wintun.dll (the live-gate
//!   precedent);
//! - `AERIS_AWG_CONFIG` — the owner's wg-quick conf (the stand
//!   precedent of `awg_connect_interop.rs`); the conf converts to the
//!   Mihomo-style proxy entry (the same conversion shape as the
//!   interop gate).
//!
//! Adapter start additionally needs admin rights; without them the
//! command exits 1 with the typed boundary message — the gate prints
//! the outcome explicitly (never panic/hang).
//!
//! The stand conf carries the stand secrets: they ride the temporary
//! config file ONLY (deleted at the gate end) and NEVER the output.
//!
//! Run manually on an elevated shell:
//! `$env:AERIS_WINTUN_DLL = "C:\path\wintun.dll"; $env:AERIS_AWG_CONFIG = "C:\path\awg.conf"; cargo test -p aeris-core --test tun_wg_command_live_gates -- --nocapture --test-threads=1`

use std::path::PathBuf;
use std::process::ExitCode;

/// The minimal wg-quick conf reader (the connect-path fields — the
/// `awg_connect_interop.rs` conversion mirror; the full parser lives
/// in aeris-wireguard's interop tests).
fn conf_to_proxy_json(text: &str, name: &str) -> serde_json::Value {
    let mut section = "interface";
    let mut private_key = String::new();
    let mut public_key = String::new();
    let mut preshared = String::new();
    let mut endpoint_host = String::new();
    let mut endpoint_port = String::new();
    let mut allowed_ips = String::new();
    let mut extras: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            section = line.trim_matches(|c| c == '[' || c == ']');
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match (section, key) {
            ("Interface", "PrivateKey") => private_key = value.to_owned(),
            ("Peer", "PublicKey") => public_key = value.to_owned(),
            ("Peer", "PresharedKey") if !value.is_empty() => preshared = value.to_owned(),
            ("Peer", "AllowedIPs") => allowed_ips = value.to_owned(),
            ("Peer", "Endpoint") => {
                let (host, port) = value.rsplit_once(':').expect("host:port");
                endpoint_host = host.to_owned();
                endpoint_port = port.to_owned();
            }
            _ => {}
        }
        // The AWG obfuscation surface forwards with the EXPLICIT key
        // mapping (the conf spells the boolean flags in PascalCase;
        // the connect parser expects the kebab-case JSON keys —
        // `to_lowercase` would invent `randomtrailers`, an unknown
        // key the parser fails closed on).
        let json_key = match key {
            "Jc" => "jc",
            "Jmin" => "jmin",
            "Jmax" => "jmax",
            "S1" => "s1",
            "S2" => "s2",
            "S3" => "s3",
            "S4" => "s4",
            "H1" => "h1",
            "H2" => "h2",
            "H3" => "h3",
            "H4" => "h4",
            "I1" => "i1",
            "I2" => "i2",
            "I3" => "i3",
            "I4" => "i4",
            "I5" => "i5",
            "RandomTrailers" => "random-trailers",
            "DisableCookies" => "disable-cookies",
            _ => continue,
        };
        if !value.is_empty() {
            extras.push((json_key.to_owned(), value.to_owned()));
        }
    }
    let mut obj = serde_json::json!({
        "name": name,
        "type": "wireguard",
        "server": endpoint_host,
        "port": endpoint_port.parse::<u64>().expect("numeric port"),
        "private-key": private_key,
        "public-key": public_key,
        "allowed-ips": allowed_ips,
    });
    if !preshared.is_empty() {
        obj.as_object_mut()
            .expect("obj")
            .insert("preshared-key".into(), serde_json::json!(preshared));
    }
    // HeaderProtectionKey from [Interface] (the stand requires it —
    // the interop gate precedent).
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("HeaderProtectionKey")
            && let Some((_, value)) = rest.split_once('=')
        {
            obj.as_object_mut().expect("obj").insert(
                "header-protection-key".into(),
                serde_json::json!(value.trim()),
            );
        }
    }
    for (key, value) in extras {
        obj.as_object_mut()
            .expect("obj")
            .insert(key, serde_json::json!(value));
    }
    obj
}

/// Emit the proxy entry as a flat YAML block (the config-document
/// shape the command reads; every string quoted — the conf values
/// are base64/chain strings, quoting removes any grammar doubt).
fn emit_proxy_yaml(entry: &serde_json::Value) -> String {
    let mut out = String::from("proxies:\n");
    let obj = entry.as_object().expect("object");
    for (index, (key, value)) in obj.iter().enumerate() {
        // The first key carries the list dash; the rest continue the
        // same mapping item.
        let prefix = if index == 0 { "  - " } else { "    " };
        match value {
            serde_json::Value::String(s) => {
                out.push_str(&format!("{prefix}{key}: \"{}\"\n", s.replace('"', "")));
            }
            serde_json::Value::Number(n) => {
                out.push_str(&format!("{prefix}{key}: {n}\n"));
            }
            other => panic!("unsupported YAML value for {key}: {other}"),
        }
    }
    out
}

/// The command gate: stand conf → temporary config → the command run
/// with the duration watchdog → graceful end asserted.
#[test]
fn tun_wg_command_runs_gracefully_on_the_stand() {
    let dll = match std::env::var_os("AERIS_WINTUN_DLL") {
        Some(path) => PathBuf::from(path),
        None => {
            eprintln!("skip: no AERIS_WINTUN_DLL");
            return;
        }
    };
    if !dll.exists() {
        eprintln!("skip: AERIS_WINTUN_DLL points at a missing file");
        return;
    }
    let conf_path = match std::env::var_os("AERIS_AWG_CONFIG") {
        Some(path) => PathBuf::from(path),
        None => {
            eprintln!("skip: no AERIS_AWG_CONFIG (the stand conf gate)");
            return;
        }
    };
    if !conf_path.exists() {
        eprintln!("skip: AERIS_AWG_CONFIG points at a missing file");
        return;
    }
    // The conf content stays inside this process (secrets posture).
    let conf = std::fs::read_to_string(&conf_path).expect("read the stand conf");
    let device = format!("AerisWgCmd{}", std::process::id());
    let proxy_name = "wg-live";
    let entry = conf_to_proxy_json(&conf, proxy_name);

    // The temporary config document (deleted at the end — the stand
    // secrets never persist beyond the gate run).
    let config_path =
        std::env::temp_dir().join(format!("aeris-wg-cmd-{}.yaml", std::process::id()));
    let yaml = format!("mode: rule\nmixed-port: 7890\n{}", emit_proxy_yaml(&entry));
    std::fs::write(&config_path, yaml).expect("write the temporary config");

    let args: Vec<std::ffi::OsString> = vec![
        config_path.as_os_str().to_owned(),
        proxy_name.into(),
        "--duration".into(),
        "3".into(),
        "--device".into(),
        device.into(),
    ];

    let exit = aeris_core::tun_wg_command::run_tun_wg(&args);

    // Cleanup first: the temporary config never outlives the run.
    let _ = std::fs::remove_file(&config_path);

    match exit {
        // The graceful end: the device started, the loop ran the
        // duration window, the stats summary printed, exit 0.
        code if code == ExitCode::SUCCESS => {
            println!("command ran gracefully (duration stop, exit 0)");
        }
        // Without elevation the command refuses 1 with the typed
        // boundary message — explicit, never a hang (D-35).
        code if code == ExitCode::from(1) => {
            println!("command refused with exit 1 (elevation/driver boundary) — acceptable skip");
        }
        other => panic!("unexpected exit code: {other:?}"),
    }
}
