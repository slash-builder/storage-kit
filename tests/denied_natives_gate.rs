//! No crate on the BenixOS dependency policy's deny list for native TLS and crypto stacks is in this crate's dependency
//! closure, on any target, with every feature on.
//!
//! `S3Backend` is given an `aws_sdk_s3::Client` by its caller, so the `s3` feature carries the SDK's types and no HTTP client:
//! the SDK's own default client is built on `aws-lc` (`aws-lc-sys` needs cmake, C and assembly) and, on macOS, on
//! `security-framework` through `rustls-native-certs`. The `http` feature's `reqwest` is on `rustls` with `ring`. This test
//! reads the closure the way `cargo tree -e normal,build --all-features --target all` prints it, so a dependency or a feature
//! that brings one of these crates back fails here, on a host where the crate is not even built. (Dev-dependencies are not
//! part of the closure: nothing a consumer links.) Reading the graph for every target needs crates that a build on one host does
//! not download: on CI the test reads it with the network when the offline cache falls short, and fails if it cannot (see
//! `tests/graph_support/mod.rs`); elsewhere it skips, with a message, where `cargo tree --offline` cannot read the graph.

mod graph_support;

use graph_support::closure;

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
