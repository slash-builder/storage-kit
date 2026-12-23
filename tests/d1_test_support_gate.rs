//! The hand-built-grant constructor is not part of a default build.
//!
//! `EpochGrant::issue` is crate-private. The one way to build a grant of any key under any name is
//! `EpochGrant::issue_for_tests`, which exists only with the `test-support` cargo feature. These checks keep that feature
//! out of the default set and the constructor behind it. (The doc tests on `EpochGrant` additionally try to call both
//! from outside the crate and must fail to compile; they are built only when the feature is off, so they run in a build
//! without it, and this file runs in every build.)
//!
//! A by-hand check of the rendered API, for a release: `cargo doc --no-deps` (default features) and confirm
//! `target/doc/storage_kit/d1/grant/struct.EpochGrant.html` has no `id="method.issue_for_tests"`; with
//! `--features test-support` it has exactly that one.

use std::collections::BTreeSet;

fn manifest() -> String {
    std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap()
}

/// The `[features]` table as `name -> members` (only the single-line `name = ["a", "b"]` form this manifest uses).
fn features(manifest: &str) -> Vec<(String, Vec<String>)> {
    let mut out = vec![];
    let mut in_table = false;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_table = line == "[features]";
            continue;
        }
        if !in_table || line.starts_with('#') || line.is_empty() {
            continue;
        }
        let (name, rest) = line
            .split_once('=')
            .expect("a feature line is `name = [..]`");
        let members = rest
            .trim()
            .strip_prefix('[')
            .and_then(|r| r.split(']').next())
            .expect("a feature's members are on one line")
            .split(',')
            .map(|m| m.trim().trim_matches('"').to_string())
            .filter(|m| !m.is_empty())
            .collect();
        out.push((name.trim().to_string(), members));
    }
    out
}

#[test]
fn test_support_is_a_feature_and_nothing_enabled_by_default_turns_it_on() {
    let table = features(&manifest());
    let get = |name: &str| {
        table
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, m)| m.clone())
    };
    assert_eq!(
        get("test-support"),
        Some(vec![]),
        "declared, depends on nothing"
    );
    // Everything `default` turns on, transitively.
    let mut on: BTreeSet<String> = BTreeSet::new();
    let mut todo = get("default").expect("a default feature set");
    while let Some(f) = todo.pop() {
        if f.starts_with("dep:") || !on.insert(f.clone()) {
            continue;
        }
        todo.extend(get(&f).unwrap_or_default());
    }
    assert!(!on.is_empty());
    assert!(!on.contains("test-support"), "default turns on {on:?}");
    // And no other feature that a consumer would select for another reason implies it.
    for (name, members) in &table {
        assert!(
            name == "test-support" || !members.iter().any(|m| m == "test-support"),
            "feature {name} implies test-support"
        );
    }
    // A dependency on this crate from its own dev-dependencies (a self-reference) would switch it on for every test build.
    assert!(
        !manifest().contains("features = [\"test-support\"]"),
        "a dependency enables test-support"
    );
}

#[test]
fn the_constructor_is_gated_and_issue_is_crate_private() {
    let src =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/d1/grant.rs")).unwrap();
    let lines: Vec<&str> = src.lines().map(str::trim).collect();
    let at = lines
        .iter()
        .position(|l| l.starts_with("pub fn issue_for_tests("))
        .expect("the test constructor exists");
    assert_eq!(lines[at - 1], "#[cfg(feature = \"test-support\")]");
    // There is exactly one constructor of that kind, and `issue` itself is not `pub`.
    assert_eq!(
        lines
            .iter()
            .filter(|l| l.contains("fn issue_for_tests("))
            .count(),
        1
    );
    assert!(lines.iter().any(|l| l.starts_with("pub(crate) fn issue(")));
    assert!(!lines.iter().any(|l| l.starts_with("pub fn issue(")));
    // No other file (in any subdirectory) hands out a public path to a hand-built grant.
    fn files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files(&path, out);
            } else {
                out.push(path);
            }
        }
    }
    let mut all = Vec::new();
    files(
        std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src/d1")),
        &mut all,
    );
    for path in all {
        if path.file_name().is_some_and(|n| n == "grant.rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            !text.contains("issue_for_tests"),
            "{} names the test constructor",
            path.display()
        );
    }
}

#[test]
fn the_record_signers_with_no_counter_are_gated_and_the_device_signer_is_crate_private() {
    let src =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/d1/mutable.rs")).unwrap();
    let lines: Vec<&str> = src.lines().map(str::trim).collect();
    let gate = "#[cfg(any(test, feature = \"test-support\"))]";
    for name in ["pub fn sign(", "pub fn sign_as_writer("] {
        let at = lines
            .iter()
            .position(|l| l.starts_with(name))
            .unwrap_or_else(|| panic!("{name} exists"));
        // The attributes that precede it include the gate.
        let mut k = at;
        let mut gated = false;
        while lines[k - 1].starts_with("#[") || lines[k - 1].starts_with("///") {
            k -= 1;
            gated |= lines[k] == gate;
        }
        assert!(gated, "{name} is not behind `test-support`");
    }
    // The device's signer is crate-private, and no other `pub fn` of the module signs a record.
    assert!(lines
        .iter()
        .any(|l| l.starts_with("pub(crate) fn sign_record(")));
    assert!(!lines.iter().any(|l| l.starts_with("pub fn sign_record(")));
    let public_signers = lines
        .iter()
        .filter(|l| l.starts_with("pub fn sign") && !l.starts_with("pub fn signing_bytes("))
        .count();
    assert_eq!(public_signers, 2, "exactly the two gated signers");
    // Only the head rule's `prepare_merging` (reached through the outbox) calls the crate-private signer.
    fn users(dir: &std::path::Path, out: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                users(&path, out);
            } else if std::fs::read_to_string(&path)
                .unwrap()
                .contains("::sign_record")
            {
                out.push(path.file_name().unwrap().to_string_lossy().into_owned());
            }
        }
    }
    let mut files = Vec::new();
    users(
        std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src/d1")),
        &mut files,
    );
    files.sort();
    assert_eq!(files, vec!["head.rs".to_string(), "mutable.rs".to_string()]);
}

#[test]
fn the_only_public_way_to_bump_a_writer_generation_stores_the_restore_ledger() {
    let src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/d1/partition.rs"))
        .unwrap();
    let lines: Vec<&str> = src.lines().map(str::trim).collect();
    assert!(lines
        .iter()
        .any(|l| l.starts_with("pub(crate) fn bump_writer_gen(")));
    assert!(!lines
        .iter()
        .any(|l| l.starts_with("pub fn bump_writer_gen(")));
    assert!(lines
        .iter()
        .any(|l| l.starts_with("pub fn bump_writer_gen_persisted(")));
}

/// `cargo metadata` of the package whose manifest is `manifest`, without its dependencies (cargo reads the manifest, so a
/// renamed dependency, a target condition, an escaped string and a downstream `[features]` entry all come out as data).
fn metadata(manifest: &std::path::Path) -> serde_json::Value {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let out = std::process::Command::new(cargo)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--no-deps",
            "--offline",
            "--manifest-path",
        ])
        .arg(manifest)
        .output()
        .expect("run cargo metadata");
    assert!(
        out.status.success(),
        "cargo metadata {}: {}",
        manifest.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("metadata is JSON")
}

/// What in the packages of `meta` turns this crate's `test-support` feature on for anything but tests: a dependency on this
/// crate (by its package name, whatever it is renamed to and whichever target it is for) that is not a dev-dependency and
/// lists the feature, or a `[features]` entry of another package that enables it through a dependency
/// (`"name/test-support"` or `"name?/test-support"`).
fn enables_test_support(meta: &serde_json::Value) -> Vec<String> {
    let mut bad = Vec::new();
    for pkg in meta["packages"].as_array().expect("packages") {
        let name = pkg["name"].as_str().unwrap_or_default();
        for dep in pkg["dependencies"].as_array().into_iter().flatten() {
            let features = dep["features"].as_array().into_iter().flatten();
            let lists = features.clone().any(|f| {
                f.as_str()
                    .is_some_and(|f| f == "test-support" || f.ends_with("/test-support"))
            });
            if dep["name"] == "slashbuilder-storage-kit" && dep["kind"] != "dev" && lists {
                bad.push(format!("{name}: dependency {}", dep["rename"]));
            }
        }
        if name != "slashbuilder-storage-kit" {
            for (feature, members) in pkg["features"].as_object().into_iter().flatten() {
                for m in members.as_array().into_iter().flatten() {
                    if m.as_str().is_some_and(|m| {
                        m.ends_with("/test-support") || m.ends_with("?/test-support")
                    }) {
                        bad.push(format!("{name}: feature {feature} enables {m}"));
                    }
                }
            }
        }
    }
    bad
}

/// A package `crafted` in a temporary directory whose manifest is `manifest_tail` after the package table, with a path
/// dependency on this crate named `{path}`.
fn crafted(manifest_tail: &str) -> serde_json::Value {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("src")).unwrap();
    std::fs::write(dir.path().join("src/lib.rs"), "").unwrap();
    let here = env!("CARGO_MANIFEST_DIR").replace('\\', "/");
    let text = format!(
        "[package]\nname = \"crafted\"\nversion = \"0.1.0\"\nedition = \"2021\"\n{}",
        manifest_tail.replace("{path}", &here)
    );
    std::fs::write(dir.path().join("Cargo.toml"), text).unwrap();
    metadata(&dir.path().join("Cargo.toml"))
}

#[test]
fn a_manifest_is_judged_by_what_cargo_reads_from_it_and_the_four_crafted_ones_are_caught() {
    let dep = "package = \"slashbuilder-storage-kit\"\npath = \"{path}\"\n";
    // Not enabling: nothing, a plain dependency, a dev-dependency with the feature (in a table of any name or target).
    assert!(enables_test_support(&crafted("")).is_empty());
    assert!(enables_test_support(&crafted(&format!("[dependencies.sk]\n{dep}"))).is_empty());
    assert!(enables_test_support(&crafted(&format!(
        "[dev-dependencies.sk]\n{dep}features = [\"test-support\"]\n"
    )))
    .is_empty());
    assert!(enables_test_support(&crafted(&format!(
        "[target.'cfg(unix)'.dev-dependencies.sk]\n{dep}features = [\"test-support\"]\n"
    )))
    .is_empty());
    // The four manifests a line scan misses:
    // 1. a renamed dependency under a table whose name contains "dev-dependencies";
    let renamed = format!("[dependencies.dev-dependencies]\n{dep}features = [\"test-support\"]\n");
    // 2. a target condition that contains "dev-dependencies";
    let target = format!(
        "[target.'cfg(feature = \"dev-dependencies\")'.dependencies.sk]\n{dep}features = [\"test-support\"]\n"
    );
    // 3. the feature name as a TOML escape;
    let escaped = format!("[dependencies.sk]\n{dep}features = [\"test\\u002dsupport\"]\n");
    // 4. a `[features]` entry that enables it through a dependency.
    let downstream =
        format!("[dependencies.sk]\n{dep}\n[features]\ndefault = [\"sk/test-support\"]\n");
    for (what, manifest) in [
        ("renamed", renamed),
        ("target", target),
        ("escaped", escaped),
        ("downstream feature", downstream),
    ] {
        assert!(
            !enables_test_support(&crafted(&manifest)).is_empty(),
            "{what} was not caught"
        );
    }
    // A crate's own `[features]` entry for its own feature is not an enabling.
    let own = serde_json::json!({"packages": [{"name": "slashbuilder-storage-kit", "dependencies": [],
        "features": {"test-support": []}}]});
    assert!(enables_test_support(&own).is_empty());
}

#[test]
fn no_manifest_in_the_repository_enables_test_support_outside_dev_dependencies() {
    fn manifests(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if path.is_dir() {
                if name != "target" && name != ".git" && name != "vectors" {
                    manifests(&path, out);
                }
            } else if name == "Cargo.toml" {
                out.push(path);
            }
        }
    }
    let mut found = Vec::new();
    manifests(std::path::Path::new(env!("CARGO_MANIFEST_DIR")), &mut found);
    assert!(!found.is_empty());
    for path in found {
        let bad = enables_test_support(&metadata(&path));
        assert!(bad.is_empty(), "{}: {bad:?}", path.display());
    }
}
