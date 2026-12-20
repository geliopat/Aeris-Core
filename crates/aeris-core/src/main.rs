use aeris_config::{ConfigDocument, UserRules};
use std::path::Path;
use std::process::ExitCode;

const HELP: &str = "Aeris Core (development scaffold)\nUsage: aeris help\n       aeris version\n       aeris config <check|test> FILE [--user-rules FILE]\nNetworking commands are not implemented yet.";

/// Reads the profile and optional user rules, runs the structural check, and
/// prints the report counters. Diagnostics never carry paths or content.
fn run_config_check(path: &Path, user_rules_path: Option<&Path>) -> ExitCode {
    let document = match ConfigDocument::read(path) {
        Ok(document) => document,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(1);
        }
    };
    let user_rules = match user_rules_path {
        Some(user_path) => match UserRules::read(user_path) {
            Ok(rules) => Some(rules),
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        },
        None => None,
    };
    match document.check_with_user_rules(user_rules.as_ref()) {
        Ok(report) => {
            println!("Structural check passed; runtime compatibility NOT verified.");
            println!(
                "Unchecked top-level fields: {}",
                report.unchecked_top_level_fields
            );
            println!(
                "Unchecked rule matchers: {}",
                report.unchecked_rule_matchers
            );
            println!("Rules following MATCH: {}", report.rules_after_match);
            println!(
                "User rules following MATCH: {}",
                report.user_rules_after_match
            );
        }
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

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
            run_config_check(Path::new(path), None)
        }
        [config, check, path, flag, user_path]
            if config == "config"
                && (check == "check" || check == "test")
                && flag == "--user-rules" =>
        {
            run_config_check(Path::new(path), Some(Path::new(user_path)))
        }
        _ => {
            eprintln!("Unsupported command. Run aeris help.");
            ExitCode::from(2)
        }
    }
}
