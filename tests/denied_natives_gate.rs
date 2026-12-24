//! No crate on the BenixOS dependency policy's deny list for native TLS and crypto stacks is in this crate's dependency
//! closure, on any target, with every feature on.
//!
//! `S3Backend` is given an `aws_sdk_s3::Client` by its caller, so the `s3` feature carries the SDK's types and no HTTP client:
//! the SDK's own default client is built on `aws-lc` (`aws-lc-sys` needs cmake, C and assembly) and, on macOS, on
//! `security-framework` through `rustls-native-certs`. The `http` feature's `reqwest` is on `rustls` with `ring`. This test
//! reads the closure the way `cargo tree -e normal,build --all-features --target all` prints it, so a dependency or a feature
//! that brings one of these crates back fails here, on a host where the crate is not even built. (Dev-dependencies are not
//! part of the closure: nothing a consumer links.) It needs the registry cache a build has filled and skips, with a message,
//! where `cargo tree --offline` cannot read the graph for want of it.

use std::collections::BTreeSet;

/// The names the policy denies outright for TLS and crypto backends, plus the crate through which the SDK's client reaches
/// `security-framework` on macOS. (`zstd-sys` is the engine's: `tests/engine_feature_gate.rs` holds it to the `engine` feature.)
const DENIED: [&str; 14] = [
    "aws-lc-sys",
    "aws-lc-rs",
    "aws-lc-fips-sys",
    "openssl",
    "openssl-sys",
    "openssl-src",
    "native-tls",
    "security-framework",
    "security-framework-sys",
    "boring",
    "boring-sys",
    "boring-sys2",
    "rustls-native-certs",
    "aws-config",
];

/// The crates of the closure, or `None` when `cargo tree` could not read the graph offline. Any other failure panics.
fn closure(args: &[&str]) -> Option<BTreeSet<String>> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let out = std::process::Command::new(cargo)
        .args([
            "tree",
            "-e",
            "normal,build",
            "--prefix",
            "none",
            "--offline",
            "--manifest-path",
        ])
        .arg(format!("{}/Cargo.toml", env!("CARGO_MANIFEST_DIR")))
        .args(args)
        .output()
        .expect("run cargo tree");
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if stderr.to_lowercase().contains("offline") {
            eprintln!(
                "SKIPPED: cargo tree --offline cannot read the dependency graph of {args:?} (the registry cache is empty): {}",
                stderr.lines().next().unwrap_or_default()
            );
            return None;
        }
        panic!("cargo tree failed: {stderr}");
    }
    Some(
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .filter_map(|l| l.split_whitespace().next())
            .map(str::to_string)
            .collect(),
    )
}

#[test]
fn no_denied_tls_or_crypto_backend_is_in_the_closure_on_any_target() {
    let Some(all) = closure(&["--all-features", "--target", "all"]) else {
        return;
    };
    for name in DENIED {
        assert!(!all.contains(name), "{name} is in the closure");
    }
    // The check can fail: the closure has the TLS stack the policy allows, `ring` (through `reqwest`), and the SDK.
    for name in ["ring", "rustls", "reqwest", "aws-sdk-s3"] {
        assert!(all.contains(name), "{name} is missing from the closure");
    }
}

#[test]
fn the_s3_feature_alone_brings_the_sdk_and_no_tls_stack() {
    let Some(s3) = closure(&[
        "--no-default-features",
        "--features",
        "s3",
        "--target",
        "all",
    ]) else {
        return;
    };
    assert!(s3.contains("aws-sdk-s3"));
    for name in DENIED
        .iter()
        .chain(["rustls", "hyper-rustls", "tokio-rustls"].iter())
    {
        assert!(
            !s3.contains(*name),
            "{name} is in the closure of the s3 feature"
        );
    }
}
