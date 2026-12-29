//! The `aeris` binary: thin entry over [`aeris_cli`] (parse → dispatch →
//! human rendering; exit codes: 0 success, 1 IPC/internal error, 2 usage
//! error — documented in HELP).

#[cfg(windows)]
use aeris_cli::{Invocation, doctor, render};
#[cfg(windows)]
use aeris_ipc::contract::ServerMessage;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    run(&args)
}

#[cfg(windows)]
fn run(args: &[String]) -> ExitCode {
    match aeris_cli::parse(args) {
        Err(message) => {
            eprintln!("aeris: {message}");
            ExitCode::from(2)
        }
        Ok(Invocation::Help) => {
            println!("{}", aeris_cli::HELP);
            ExitCode::SUCCESS
        }
        Ok(Invocation::Version) => {
            println!("{}", aeris_cli::version());
            ExitCode::SUCCESS
        }
        Ok(Invocation::Doctor) => {
            // Diagnostic report, not a gate: exits 0 after printing
            // (D-60); the warn/fail markers carry the signal.
            let report = doctor::run(aeris_cli::endpoint_from_env().as_deref());
            println!("{}", report.render());
            ExitCode::SUCCESS
        }
        Ok(Invocation::Watch(events)) => {
            let pipe = aeris_cli::endpoint_from_env();
            let mut received = 0u64;
            let mut emit = |message: &ServerMessage| {
                if let ServerMessage::Event {
                    stream,
                    seq,
                    payload,
                } = message
                {
                    println!("{}", render::event(stream, *seq, payload));
                    received += 1;
                }
            };
            match aeris_cli::execute_events(&events, pipe.as_deref(), &mut emit) {
                Ok(_) => {
                    println!("events received: {received}");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("aeris: {}", render::error(&error));
                    ExitCode::FAILURE
                }
            }
        }
        Ok(Invocation::Invoke(command)) => {
            let (method, _) = aeris_cli::method_and_params(&command, None);
            let pipe = aeris_cli::endpoint_from_env();
            match aeris_cli::execute(&command, pipe.as_deref()) {
                Ok(value) => {
                    println!("{}", render::result(method, &value));
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("aeris: {}", render::error(&error));
                    ExitCode::FAILURE
                }
            }
        }
    }
}

/// The product surface is Windows-only (AGENTS §2); on other targets the
/// binary reports honestly instead of pretending (the parsing/rendering
/// library stays platform-neutral and fully tested everywhere).
#[cfg(not(windows))]
fn run(_args: &[String]) -> ExitCode {
    eprintln!("aeris: the product surface is Windows-only (AGENTS §2)");
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    // The binary is a thin shell over the library: every dispatch branch
    // is covered by the library tests (parse/render/doctor) and the
    // integration suite (tests/cli_e2e.rs drives the same paths against
    // a real server pipe). The exit-code convention (0 success, 1
    // IPC/internal, 2 usage) is the only binary-local logic.
    #[test]
    fn exit_code_constants_match_the_documented_convention() {
        // 0 — success, 1 — IPC/internal (FAILURE), 2 — usage (HELP
        // documents it; the binary sets `ExitCode::from(2)`). ExitCode
        // has no public code accessor — the convention is pinned via
        // equality with the explicit numeric forms.
        let success = std::process::ExitCode::SUCCESS;
        let failure = std::process::ExitCode::FAILURE;
        assert_eq!(std::process::ExitCode::from(0u8), success);
        assert_eq!(std::process::ExitCode::from(1u8), failure);
        assert_ne!(success, failure);
    }
}
