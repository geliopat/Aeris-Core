//! `aeris-svc` — the `AerisSvc` Windows service binary (SYS-01, stage 12
//! slice 12-3a; D-62 naming: SCM name `AerisSvc`, display «Aeris Core»).
//!
//! Modes:
//! - `service` — SCM dispatch (the installed-service path);
//! - `run [CORE_ARGS...]` — foreground supervision (debugging without
//!   installation; the same watchdog policy);
//! - `help`/`version` — local diagnostics.
//!
//! Installation is a documented `sc.exe` operation (skeleton has no
//! built-in install/uninstall — the live gate lands in 12-3c):
//! `sc.exe create AerisSvc binPath= "<dir>\aeris-svc.exe service"`
//! (display name «Aeris Core» via `sc.exe description`).
#![forbid(unsafe_code)] // M-06: крейт unsafe-free
use std::ffi::OsString;
use std::process::ExitCode;

const HELP: &str = "AerisSvc service skeleton (stage 12, slice 12-3a)\n\
Usage: aeris-svc service            run as a Windows service (SCM dispatch)\n\
       aeris-svc run [ARGS...]     foreground supervision of aeris-core.exe\n\
       aeris-svc help | version    local diagnostics\n\
Installation: sc.exe create AerisSvc binPath= \"<dir>\\aeris-svc.exe service\"";

fn is_flag(arg: &std::ffi::OsStr, names: &[&str]) -> bool {
    arg.to_str().is_some_and(|s| names.contains(&s))
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [] => {
            println!("{HELP}");
            ExitCode::SUCCESS
        }
        [arg] if is_flag(arg, &["help", "--help", "-h"]) => {
            println!("{HELP}");
            ExitCode::SUCCESS
        }
        [arg] if is_flag(arg, &["version", "--version", "-V"]) => {
            println!("AerisSvc {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        [arg] if arg == "service" => {
            #[cfg(windows)]
            {
                let code = aeris_service::scm::run_as_service();
                if code == 0 {
                    ExitCode::SUCCESS
                } else {
                    eprintln!("aeris-svc: service dispatcher failed (Win32 error {code})");
                    ExitCode::FAILURE
                }
            }
            #[cfg(not(windows))]
            {
                eprintln!("aeris-svc service mode targets Windows SCM only");
                ExitCode::FAILURE
            }
        }
        [first, rest @ ..] if first == "run" => {
            #[cfg(windows)]
            {
                aeris_service::scm::run_foreground(rest.to_vec())
            }
            #[cfg(not(windows))]
            {
                eprintln!("aeris-svc supervision targets the Windows core child only");
                ExitCode::FAILURE
            }
        }
        _ => {
            eprintln!("Unsupported command. Run aeris-svc help.");
            ExitCode::from(2)
        }
    }
}
