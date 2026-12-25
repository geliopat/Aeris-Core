use std::process::Command;

#[test]
fn version_is_reported() {
    let output = Command::new(env!("CARGO_BIN_EXE_aeris-core"))
        .arg("version")
        .output()
        .expect("run CLI");
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        concat!("Aeris Core ", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn help_describes_the_config_subcommands() {
    let output = Command::new(env!("CARGO_BIN_EXE_aeris-core"))
        .arg("help")
        .output()
        .expect("run CLI");
    assert!(output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .any(|line| line.trim() == "aeris config <check|test> FILE [--user-rules FILE]")
    );
}

#[test]
fn unsupported_command_fails() {
    let output = Command::new(env!("CARGO_BIN_EXE_aeris-core"))
        .args(["vpn", "start"])
        .output()
        .expect("run CLI");
    assert_eq!(output.status.code(), Some(2));
}

// D-54 б4: the remaining main() dispatch arms (no args, connect, resolve).

#[test]
fn no_arguments_prints_help() {
    let output = Command::new(env!("CARGO_BIN_EXE_aeris-core"))
        .output()
        .expect("run CLI");
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("Usage: aeris"));
}

#[test]
fn connect_dispatch_reports_unreadable_config_without_path() {
    let secret_path = "nonexistent-aeris-connect-token-55.yaml";
    let output = Command::new(env!("CARGO_BIN_EXE_aeris-core"))
        .args([
            "connect",
            secret_path,
            "any-proxy",
            "--target",
            "127.0.0.1:80",
        ])
        .output()
        .expect("run CLI");
    assert_eq!(output.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(secret_path));
}

#[test]
fn resolve_dispatch_requires_its_flags() {
    let output = Command::new(env!("CARGO_BIN_EXE_aeris-core"))
        .arg("resolve")
        .output()
        .expect("run CLI");
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("requires --doh"));
}

#[test]
fn configuration_check_and_test_alias_work() {
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../aeris-config/tests/fixtures/basic.yaml");
    for subcommand in ["check", "test"] {
        let output = Command::new(env!("CARGO_BIN_EXE_aeris-core"))
            .args(["config", subcommand])
            .arg(&fixture)
            .output()
            .expect("run CLI");
        assert!(output.status.success());
        assert!(String::from_utf8_lossy(&output.stdout).contains("NOT verified"));
    }
}

#[test]
fn unreadable_configuration_returns_error_without_path() {
    let secret_path = "nonexistent-aeris-fixture-private-token-123.yaml";
    let output = Command::new(env!("CARGO_BIN_EXE_aeris-core"))
        .args(["config", "test", secret_path])
        .output()
        .expect("run CLI");
    assert_eq!(output.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(secret_path));
}

#[test]
fn config_check_accepts_user_rules() {
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../aeris-config/tests/fixtures/basic.yaml");
    let user_rules = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../aeris-config/tests/fixtures/user-rules.yaml");
    let output = Command::new(env!("CARGO_BIN_EXE_aeris-core"))
        .args(["config", "check"])
        .arg(&fixture)
        .args(["--user-rules", user_rules.to_str().expect("utf-8 path")])
        .output()
        .expect("run CLI");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("NOT verified"));
    // The user rule precedes MATCH in basic.yaml, so nothing follows it.
    assert!(stdout.contains("User rules following MATCH: 0"));
}

#[test]
fn config_check_rejects_invalid_user_rules_without_path() {
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../aeris-config/tests/fixtures/basic.yaml");
    let secret_dir = std::env::temp_dir().join("aeris-cli-test-secret-dir-77");
    std::fs::create_dir_all(&secret_dir).expect("temp dir");
    // A rule without a comma is invalid; the diagnostic must not leak paths.
    let bad_rules = secret_dir.join("private-user-rules-88.yaml");
    std::fs::write(&bad_rules, "- justtext\n").expect("write bad rules");
    let output = Command::new(env!("CARGO_BIN_EXE_aeris-core"))
        .args(["config", "check"])
        .arg(&fixture)
        .args(["--user-rules"])
        .arg(&bad_rules)
        .output()
        .expect("run CLI");
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("private-user-rules-88"), "path leaked");
    assert!(!stderr.contains("justtext"), "content leaked");
    let _ = std::fs::remove_dir_all(&secret_dir);
}

#[test]
fn config_check_missing_user_rules_file_returns_error_without_path() {
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../aeris-config/tests/fixtures/basic.yaml");
    let secret_path = "nonexistent-aeris-user-rules-token-99.yaml";
    let output = Command::new(env!("CARGO_BIN_EXE_aeris-core"))
        .args(["config", "check"])
        .arg(&fixture)
        .args(["--user-rules", secret_path])
        .output()
        .expect("run CLI");
    assert_eq!(output.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(secret_path));
}
