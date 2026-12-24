//! What the tests that read this package's dependency graph share: `cargo tree` and the rule for when it cannot be read.
//!
//! The graph for every target needs the manifests of crates that a build on one host never downloads. So a runner that has
//! only built (a one-target cache) cannot read it with `--offline`. Where `CI` is set the tree is then read with the network
//! (`--locked`, so the lockfile decides the versions), and if that fails too the test fails: a check that is not run is not
//! a pass. Anywhere else (a sandbox with no registry cache) the test says it skipped and returns.

use std::collections::BTreeSet;
use std::process::Command;

fn cargo() -> Command {
    Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string()))
}

/// Whether this run is a CI run: GitHub Actions and most other runners set `CI` to `true`.
fn on_ci() -> bool {
    matches!(std::env::var("CI").as_deref(), Ok("true") | Ok("1"))
}

fn tree(extra: &[&str], args: &[&str]) -> std::process::Output {
    cargo()
        .args([
            "tree",
            "-e",
            "normal,build",
            "--prefix",
            "none",
            "--manifest-path",
        ])
        .arg(format!("{}/Cargo.toml", env!("CARGO_MANIFEST_DIR")))
        .args(extra)
        .args(args)
        .output()
        .expect("run cargo tree")
}

/// The line of cargo's stderr that says what went wrong (the first `error`), not a "waiting for file lock" notice before it.
fn headline(stderr: &str) -> &str {
    stderr
        .lines()
        .find(|l| l.starts_with("error"))
        .or_else(|| stderr.lines().next())
        .unwrap_or_default()
}

/// The crate names in the dependency closure of this package for `args` (features, targets), or `None` for a skip: only
/// outside CI, and only when `cargo tree --offline` could not read the graph. Any other failure panics, and so does a failure
/// on CI after the network was tried.
pub fn closure(args: &[&str]) -> Option<BTreeSet<String>> {
    let mut out = tree(&["--offline"], args);
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        if !stderr.to_lowercase().contains("offline") {
            panic!("cargo tree failed: {stderr}");
        }
        if !on_ci() {
            eprintln!(
                "SKIPPED: cargo tree --offline cannot read the dependency graph of {args:?} (the registry cache is missing crates): {}",
                headline(&stderr)
            );
            return None;
        }
        out = tree(&["--locked"], args);
        if !out.status.success() {
            panic!(
                "on CI, cargo tree --locked could not read the dependency graph of {args:?} either (the check must run, not skip): {}",
                headline(&String::from_utf8_lossy(&out.stderr))
            );
        }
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
