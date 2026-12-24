//! The storage engine is the `engine` feature, on by default, and `d1` does not need it.
//!
//! These checks read `cargo metadata` and `cargo tree` for this package, so they run in every build (default features
//! included): the dependencies only the engine uses are optional and belong to the feature, the other features that name
//! engine items imply it, and a build with `default-features = false` links none of the engine's crates (in particular no
//! `zstd-sys`, a native crate). The compile-time side is in the doc tests of `src/lib.rs`: without the feature the engine's
//! items are not there (they run in a build without the feature).

use std::collections::BTreeSet;

fn cargo() -> std::process::Command {
    std::process::Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string()))
}

fn manifest_path() -> String {
    format!("{}/Cargo.toml", env!("CARGO_MANIFEST_DIR"))
}

/// This package, as `cargo metadata --no-deps` describes it.
fn package() -> serde_json::Value {
    let out = cargo()
        .args([
            "metadata",
            "--format-version",
            "1",
            "--no-deps",
            "--offline",
            "--manifest-path",
        ])
        .arg(manifest_path())
        .output()
        .expect("run cargo metadata");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let meta: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    meta["packages"][0].clone()
}

/// The normal dependencies of the package as `name -> optional`.
fn dependencies(package: &serde_json::Value) -> Vec<(String, bool)> {
    package["dependencies"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["kind"].is_null() && d["target"].is_null())
        .map(|d| {
            (
                d["name"].as_str().unwrap().to_string(),
                d["optional"].as_bool().unwrap(),
            )
        })
        .collect()
}

fn feature(package: &serde_json::Value, name: &str) -> BTreeSet<String> {
    package["features"][name]
        .as_array()
        .unwrap_or_else(|| panic!("feature {name} exists"))
        .iter()
        .map(|m| m.as_str().unwrap().to_string())
        .collect()
}

/// The crates the engine alone uses.
const ENGINE_ONLY: [&str; 8] = [
    "fastcdc",
    "zstd",
    "memmap2",
    "serde",
    "serde_json",
    "tokio",
    "async-trait",
    "time",
];

/// The crates `d1` uses (and the rest of the crate with no features at all).
const ALWAYS: [&str; 3] = ["blake3", "hex", "thiserror"];

#[test]
fn the_engine_is_a_default_feature_made_of_exactly_the_crates_only_it_uses() {
    let pkg = package();
    let engine = feature(&pkg, "engine");
    let want: BTreeSet<String> = ENGINE_ONLY.iter().map(|c| format!("dep:{c}")).collect();
    assert_eq!(engine, want);
    assert!(feature(&pkg, "default").contains("engine"));
    // The engine's crates are optional, so that nothing but the feature switches them on; the other crates are not.
    let deps = dependencies(&pkg);
    for name in ENGINE_ONLY {
        let optional = deps.iter().find(|(n, _)| n == name).map(|(_, o)| *o);
        assert_eq!(optional, Some(true), "{name} is optional");
    }
    for name in ALWAYS {
        let optional = deps.iter().find(|(n, _)| n == name).map(|(_, o)| *o);
        assert_eq!(optional, Some(false), "{name} is not optional");
    }
}

#[test]
fn the_features_that_name_engine_items_imply_the_engine() {
    let pkg = package();
    for name in ["s3", "http"] {
        assert!(
            feature(&pkg, name).contains("engine"),
            "{name} implies engine"
        );
    }
}

/// The names of the normal and build dependencies of this package with the given features.
fn closure(args: &[&str]) -> BTreeSet<String> {
    let out = cargo()
        .args([
            "tree",
            "-e",
            "normal,build",
            "--prefix",
            "none",
            "--offline",
            "--manifest-path",
        ])
        .arg(manifest_path())
        .args(args)
        .output()
        .expect("run cargo tree");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .map(str::to_string)
        .collect()
}

#[test]
fn a_build_without_default_features_links_none_of_the_engine_and_no_native_zstd() {
    let without = closure(&["--no-default-features"]);
    for name in ENGINE_ONLY.iter().chain(["zstd-sys", "zstd-safe"].iter()) {
        assert!(!without.contains(*name), "{name} is in the closure");
    }
    // What d1 needs is there.
    for name in ALWAYS
        .iter()
        .chain(["hpke", "ed25519-dalek", "chacha20poly1305"].iter())
    {
        assert!(without.contains(*name), "{name} is missing");
    }
    // With the feature the same names are there: the check above can fail.
    let with = closure(&["--no-default-features", "--features", "engine"]);
    for name in ENGINE_ONLY.iter().chain(["zstd-sys"].iter()) {
        assert!(
            with.contains(*name),
            "{name} is not in the closure with the engine"
        );
    }
    // The network backends bring the engine with them.
    let s3 = closure(&["--no-default-features", "--features", "s3"]);
    assert!(s3.contains("zstd-sys"));
}
