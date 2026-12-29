// The TUN command layer and the payload pipeline live in the crate's
// library surface (src/lib.rs): the binary is a thin CLI over them.
// Stage 12 (slice 12-2b, D-60 decision 4): the local diagnostics
// (config check / connect / resolve) live in `crate::diagnostics` —
// the product CLI `aeris` (crate `aeris-cli`) is the single user entry
// point and delegates to the SAME copy (AGENTS §3: no duplicated
// code). The scaffold keeps its command surface until the service
// slice (12-3) redefines its role.
use std::path::Path;
use std::process::ExitCode;

const HELP: &str = "Aeris Core (development scaffold)\nUsage: aeris help\n       aeris version\n       aeris config <check|test> FILE [--user-rules FILE]\n       aeris connect FILE PROXY --target HOST:PORT\n       aeris resolve --doh URL --bootstrap IP[,IP] --name NAME [--qtype A|AAAA]\n       aeris tun plan FILE [--user-rules FILE]\n       aeris tun wg FILE PROXY [--duration SECS] [--device NAME]\n       (connect: VLESS-over-TCP or VLESS-over-REALITY to a node;\n        resolve: diagnostic DoH query through the plain-DNS bootstrap layer;\n        tun plan: diagnostic derivation of the TUN model from a config file;\n        tun wg: diagnostic foreground run of the WG tunnel profile —\n        real Wintun device (MTU 1420) + graceful stop (duration/Ctrl-C))";

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [] => {
            println!("{HELP}");
            ExitCode::SUCCESS
        }
        [arg] if arg == "help" || arg == "--help" || arg == "-h" => {
            println!("{HELP}");
            ExitCode::SUCCESS
        }
        [arg] if arg == "version" || arg == "--version" || arg == "-V" => {
            println!("Aeris Core {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        [config, check, path] if config == "config" && (check == "check" || check == "test") => {
            aeris_core::diagnostics::run_config_check(Path::new(path), None)
        }
        [config, check, path, flag, user_path]
            if config == "config"
                && (check == "check" || check == "test")
                && flag == "--user-rules" =>
        {
            aeris_core::diagnostics::run_config_check(Path::new(path), Some(Path::new(user_path)))
        }
        [connect, path, proxy, flag, target] if connect == "connect" && flag == "--target" => {
            aeris_core::diagnostics::run_connect(
                Path::new(path),
                proxy.as_os_str(),
                target.as_os_str(),
            )
        }
        // C.7d3: the diagnostic TUN derivation command. The dispatcher
        // owns usage errors (exit 2); the derivation itself returns
        // 0/1 (contract decision 3).
        [tun, plan, path] if tun == "tun" && plan == "plan" => {
            aeris_core::tun_command::run_tun_plan(Path::new(path), None)
        }
        [tun, plan, path, flag, user_path]
            if tun == "tun" && plan == "plan" && flag == "--user-rules" =>
        {
            aeris_core::tun_command::run_tun_plan(Path::new(path), Some(Path::new(user_path)))
        }
        // A8.4: the WG tunnel command layer owns its usage errors
        // (exit 2); runtime refusals exit 1, the graceful end 0.
        [tun, wg, rest @ ..] if tun == "tun" && wg == "wg" => {
            aeris_core::tun_wg_command::run_tun_wg(rest)
        }
        [first, rest @ ..] if first.as_os_str() == "resolve" => {
            aeris_core::diagnostics::run_resolve(rest)
        }
        _ => {
            eprintln!("Unsupported command. Run aeris help.");
            ExitCode::from(2)
        }
    }
}
