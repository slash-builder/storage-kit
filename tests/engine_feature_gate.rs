//! The storage engine is the `engine` feature, on by default, and `d1` does not need it.
//!
//! These checks read `cargo metadata` and `cargo tree` for this package, so they run in every build (default features
//! included): the dependencies only the engine uses are optional and belong to the feature, the other features that name
//! engine items imply it, and a build with `default-features = false` links none of the engine's crates (in particular no
//! `zstd-sys`, a native crate). The compile-time side is in the doc tests of `src/lib.rs`: without the feature the engine's
//! items are not there (they run in a build without the feature).
//!
//! The metadata checks need no registry. The closure checks run `cargo tree --offline`, which needs the registry cache that
//! a build has already filled; where that cache is empty (an offline sandbox) they say so and skip. A failure for any other
//! reason, and any wrong answer from metadata or a closure that was read, fails the test.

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

/// The names of the normal and build dependencies of this package with the given features, or `None` when `cargo tree`
/// could not read the dependency graph because it is offline and the registry cache is missing a crate. Any other failure
/// panics.
fn closure(args: &[&str]) -> Option<BTreeSet<String>> {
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
fn a_build_without_default_features_links_none_of_the_engine_and_no_native_zstd() {
    let Some(without) = closure(&["--no-default-features"]) else {
        return;
    };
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
    let with = closure(&["--no-default-features", "--features", "engine"])
        .expect("the closure with the engine reads when the one without it did");
    for name in ENGINE_ONLY.iter().chain(["zstd-sys"].iter()) {
        assert!(
            with.contains(*name),
            "{name} is not in the closure with the engine"
        );
    }
    // The network backends bring the engine with them.
    let s3 = closure(&["--no-default-features", "--features", "s3"])
        .expect("the closure with s3 reads when the one without it did");
    assert!(s3.contains("zstd-sys"));
}

/// Every feature and every dependency that switching `name` on switches on, through other features (`dep:x`, `x/feat` and
/// `x?/feat` count as the dependency `x`).
fn reached(package: &serde_json::Value, name: &str) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut todo = vec![name.to_string()];
    while let Some(feature_name) = todo.pop() {
        if !seen.insert(feature_name.clone()) {
            continue;
        }
        for member in feature(package, &feature_name) {
            let member = member.split('/').next().unwrap().trim_end_matches('?');
            match member.strip_prefix("dep:") {
                Some(dep) => {
                    seen.insert(format!("dep:{dep}"));
                }
                None if package["features"][member].is_array() => todo.push(member.to_string()),
                None => {
                    seen.insert(format!("dep:{member}"));
                }
            }
        }
    }
    seen
}

#[test]
fn the_features_that_do_not_name_engine_items_do_not_bring_the_engine() {
    let pkg = package();
    // `ns` is the namespace layer, `test-support` and `conformance` are for tests and backend authors: a consumer of d1 and
    // one of them must not get the engine (nor the native `zstd-sys`) back through them.
    for name in ["ns", "test-support", "conformance"] {
        let all = reached(&pkg, name);
        for forbidden in ["engine", "s3", "http"] {
            assert!(
                !all.contains(forbidden),
                "{name} reaches the feature {forbidden}"
            );
        }
        for krate in ENGINE_ONLY {
            assert!(
                !all.contains(&format!("dep:{krate}")),
                "{name} switches on the engine's dependency {krate}"
            );
        }
    }
    // The walk can see an implication: `conformance` is `ns`, and `s3` reaches `engine`.
    assert!(reached(&pkg, "conformance").contains("ns"));
    assert!(reached(&pkg, "s3").contains("engine"));

    // The same, read from the dependency graph.
    let Some(closure) = closure(&[
        "--no-default-features",
        "--features",
        "ns,test-support,conformance",
    ]) else {
        return;
    };
    for name in ENGINE_ONLY.iter().chain(["zstd-sys", "zstd-safe"].iter()) {
        assert!(
            !closure.contains(*name),
            "{name} is in the closure of d1 with ns, test-support and conformance"
        );
    }
    assert!(closure.contains("cap-std"), "ns is in that closure");
}
