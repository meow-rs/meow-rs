//! End-to-end CLI failure-semantics coverage for the server-inbound
//! matrix. These tests spawn the real `meow-bench` binary with dummy
//! measured-binary paths: the failures under test (port squatter, CLI
//! contract violations) all trigger before any child spawn, so no real
//! meow/mihomo binary is needed.

use std::net::TcpListener;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_meow-bench");

fn run_bench(args: &[&str]) -> std::process::Output {
    Command::new(BIN)
        .args(args)
        .output()
        .expect("meow-bench spawns")
}

#[test]
fn port_squatter_fails_before_any_report_is_written() {
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("results.json");
    // A pre-existing output file must survive a failed run untouched.
    std::fs::write(&output, "{\"sentinel\": true}\n").unwrap();

    // Squat the first pair's outer-server port (leg 0, meow: M=17900,
    // O=17901, S=17902). The harness must reject the squatted port before
    // spawning anything, so the dummy binary paths never matter.
    let _squatter = TcpListener::bind("127.0.0.1:17901").unwrap();

    let out = run_bench(&[
        "--rust-binary",
        "/nonexistent-meow",
        "--go-binary",
        "/nonexistent-mihomo",
        "--only",
        "server-inbound",
        "--output",
        output.to_str().unwrap(),
    ]);

    assert!(
        !out.status.success(),
        "a squatted pair port must exit nonzero: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(&output).unwrap(),
        "{\"sentinel\": true}\n",
        "a failed run leaves the pre-existing output untouched"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("17901") || stderr.contains("squat"),
        "the squatter is reported, got: {stderr}"
    );
}

#[test]
fn missing_go_binary_is_rejected_before_spawning() {
    let out = run_bench(&[
        "--rust-binary",
        "/nonexistent-meow",
        "--only",
        "server-inbound",
    ]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--go-binary"),
        "the missing --go-binary contract is reported, got: {stderr}"
    );
}

#[test]
fn server_inbound_flag_rejects_other_only_values() {
    let out = run_bench(&[
        "--rust-binary",
        "/nonexistent-meow",
        "--go-binary",
        "/nonexistent-mihomo",
        "--server-inbound",
        "--only",
        "throughput",
    ]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--server-inbound cannot be combined"),
        "got: {stderr}"
    );
}

#[test]
fn nonstandard_binary_arg_is_rejected() {
    let out = run_bench(&[
        "--rust-binary",
        "/nonexistent-meow",
        "--go-binary",
        "/nonexistent-mihomo",
        "--binary-arg=-c",
        "--only",
        "server-inbound",
    ]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--binary-arg"), "got: {stderr}");
}
