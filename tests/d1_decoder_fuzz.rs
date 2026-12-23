//! Randomised decoding: every format this crate reads from bytes it did not write is fed mutations of valid encodings, and
//! must never panic or hang, must read back to the bytes it was given when it accepts them, and (for the stores that load
//! a file) must change nothing when it refuses one.
//!
//! Needs the `test-support` feature (a restore ledger body is signed by hand, so that the layout checks are reached).
//!
//! By default each target gets a fixed number of mutations from a fixed seed, so the test is quick and repeatable. For a
//! long local run:
//!
//! ```text
//! D1_FUZZ_SECS=240 D1_FUZZ_SEED=7 D1_FUZZ_OUT=/some/dir cargo test --release --features test-support \
//!     --test d1_decoder_fuzz -- --nocapture
//! ```
//!
//! `D1_FUZZ_SECS` is the time for each target, and `D1_FUZZ_OUT` receives the inputs that made a decoder panic, hang or
//! break an invariant (`crash-<target>-<n>.bin`) and a summary. The mutations are bit flips, byte changes, insertions,
//! deletions, truncations, repeated and spliced runs, and changes of a byte to a boundary value.
#![cfg(feature = "test-support")]

mod common;

use common::{outbox_for, test_unit, Steward, LEDGER};
use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::{Duration, Instant};
use storage_kit::d1::*;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

const BOUNDARY: [u8; 8] = [0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff, 0x10, 0x20];

fn mutate(rng: &mut Rng, pool: &[Vec<u8>]) -> Vec<u8> {
    let mut out = pool[rng.below(pool.len())].clone();
    for _ in 0..=rng.below(4) {
        if out.is_empty() {
            out.push(rng.next() as u8);
            continue;
        }
        let at = rng.below(out.len());
        match rng.below(9) {
            0 => out[at] ^= 1 << rng.below(8),
            1 => out[at] = rng.next() as u8,
            2 => out[at] = BOUNDARY[rng.below(BOUNDARY.len())],
            3 => out.insert(at, rng.next() as u8),
            4 => {
                out.remove(at);
            }
            5 => out.truncate(at),
            6 => {
                // Repeat a run.
                let end = (at + 1 + rng.below(16)).min(out.len());
                let run = out[at..end].to_vec();
                out.splice(at..at, run);
            }
            7 => {
                // Splice a run of another input.
                let other = &pool[rng.below(pool.len())];
                if !other.is_empty() {
                    let a = rng.below(other.len());
                    let b = (a + 1 + rng.below(24)).min(other.len());
                    out.splice(at..at, other[a..b].iter().copied());
                }
            }
            _ => {
                // A length field: set four bytes at `at` to a big-endian boundary value.
                let v = [0u32, 1, 0xffff, 0x00ff_ffff, 0xffff_ffff][rng.below(5)].to_be_bytes();
                for (i, b) in v.iter().enumerate() {
                    if at + i < out.len() {
                        out[at + i] = *b;
                    }
                }
            }
        }
        if out.len() > 1 << 20 {
            out.truncate(1 << 20);
        }
    }
    out
}

/// `Ok(true)`: accepted; `Ok(false)`: refused; `Err`: a broken invariant.
type Check = Box<dyn Fn(&[u8]) -> Result<bool, String>>;

struct Target {
    name: &'static str,
    seeds: Vec<Vec<u8>>,
    check: Check,
}

/// A decoder `parse` whose accepted input reads back to the same bytes.
fn canonical<T>(
    name: &'static str,
    seeds: Vec<Vec<u8>>,
    parse: impl Fn(&[u8]) -> D1Result<T> + 'static,
    write: impl Fn(&T) -> Vec<u8> + 'static,
) -> Target {
    Target {
        name,
        seeds,
        check: Box::new(move |b| match parse(b) {
            Ok(v) if write(&v) == b => Ok(true),
            Ok(v) => {
                let back = write(&v);
                let at = b.iter().zip(&back).position(|(x, y)| x != y);
                Err(format!(
                    "accepted {} bytes that read back as {} others (first difference at {at:?})",
                    b.len(),
                    back.len()
                ))
            }
            Err(_) => Ok(false),
        }),
    }
}

struct World {
    steward: Steward,
    st: PartitionState,
    ring: DeviceKeyring,
}

/// The world the seeds are made in. It is leaked: the checks that sign borrow the steward for the life of the test.
fn world() -> &'static World {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let ring = steward.onboard(&mut st, "device-a");
    Box::leak(Box::new(World { steward, st, ring }))
}

fn targets() -> Vec<Target> {
    let w = world();
    let tag = *w.st.tag();
    let steward = &w.steward;
    let mut targets = Vec::new();

    targets.push(canonical(
        "steward-certificate",
        vec![steward.key.cert().to_bytes().to_vec()],
        StewardCert::from_bytes,
        |c| c.to_bytes().to_vec(),
    ));
    targets.push(canonical(
        "certificate-revocation",
        vec![steward.revocation(1, 2).to_bytes().to_vec()],
        StewardCertRevocation::from_bytes,
        |c| c.to_bytes().to_vec(),
    ));

    // A seal-key attestation.
    let mut other = steward.private("someone");
    let challenge = steward.challenge(&mut other, "device-a").unwrap();
    let public = DeviceSealKey::generate().unwrap().public();
    let attestation = steward
        .attest(other.tag(), "device-a", challenge, &public)
        .unwrap();
    targets.push(canonical(
        "seal-key-attestation",
        vec![attestation.to_bytes().to_vec()],
        SealKeyAttestation::from_bytes,
        |a| a.to_bytes().to_vec(),
    ));

    // The secrets of a unit.
    let mut unit = test_unit();
    unit.record_gen_persisted(tag, 3, |_| Ok(())).unwrap();
    unit.record_gen_persisted(*other.tag(), 1, |_| Ok(()))
        .unwrap();
    // The seal key is stored clamped (RFC 9180), so a key that is not clamped reads back as its clamped form: everything
    // else reads back as it was, and what is written reads back as itself.
    targets.push(Target {
        name: "device-secrets",
        seeds: vec![unit.to_bytes().to_vec(), test_unit().to_bytes().to_vec()],
        check: Box::new(|b| match DeviceSecrets::from_bytes(b) {
            Err(_) => Ok(false),
            Ok(v) => {
                let written = v.to_bytes().to_vec();
                let same_outside_the_key =
                    written.len() == b.len() && written[..1] == b[..1] && written[33..] == b[33..];
                let again = DeviceSecrets::from_bytes(&written)
                    .map_err(|e| format!("written bytes were refused: {e}"))?
                    .to_bytes()
                    .to_vec();
                if same_outside_the_key && again == written {
                    Ok(true)
                } else {
                    Err("accepted secrets that do not read back".into())
                }
            }
        }),
    });

    // An epoch grant and a block.
    let grant =
        w.st.grant_epoch(&steward.realm, &steward.key, LEDGER, "device-a", 1)
            .unwrap();
    targets.push(canonical(
        "epoch-grant",
        vec![grant.to_canonical_bytes()],
        EpochGrant::from_canonical_bytes,
        |g| g.to_canonical_bytes(),
    ));
    let block = w.ring.seal_for_tag(&tag, 1, b"a value").unwrap();
    let big = w.ring.seal_for_tag(&tag, 1, &[7u8; 300]).unwrap();
    targets.push(canonical(
        "block",
        vec![block.to_canonical_bytes(), big.to_canonical_bytes()],
        D1Block::from_canonical_bytes,
        |b| b.to_canonical_bytes(),
    ));

    // A record (signed through an outbox), and a writer list and registration.
    let unit_for_outbox = common::granted(&tag);
    let writer = derive_writer_key(unit_for_outbox.device_root(), &steward.realm_id, &tag, 0);
    let list = steward.list(&w.st, 1, &[&writer]);
    let mut store = CasMutableStore::new(tag, steward.certs());
    store.add_list(&list).unwrap();
    let disk = MemoryDurable::new();
    let mut outbox = outbox_for(disk.clone()).unwrap();
    let key_id = [5u8; KEY_ID_LEN];
    let mut records = Vec::new();
    for n in 0..3u8 {
        let b = w.ring.seal_for_tag(&tag, 1, &[n; 8]).unwrap();
        let signed = outbox
            .sign_write(&unit_for_outbox, &mut store, &writer, key_id, &b)
            .unwrap();
        records.push(signed.record.to_bytes());
    }
    targets.push(canonical("record", records, CasUpdate::from_bytes, |r| {
        r.to_bytes()
    }));
    targets.push(canonical(
        "writer-list",
        vec![list.to_bytes()],
        WriterList::from_bytes,
        |l| l.to_bytes(),
    ));
    let registration = WriterKeyRegistration::create(
        &steward.identity_of("device-a"),
        &writer,
        &steward.realm_id,
        &tag,
        0,
        &public,
    )
    .unwrap();
    targets.push(canonical(
        "writer-registration",
        vec![registration.to_bytes().to_vec()],
        WriterKeyRegistration::from_bytes,
        |r| r.to_bytes().to_vec(),
    ));

    // A restore request and grant.
    let request = RestoreRequest::sign(
        &steward.identity_of("device-a"),
        &steward.realm_id,
        &tag,
        "device-a",
        unit_for_outbox.install_marker().as_bytes(),
        &[3; RESTORE_NONCE_LEN],
    )
    .unwrap();
    targets.push(canonical(
        "restore-request",
        vec![request.to_bytes()],
        RestoreRequest::from_bytes,
        |r| r.to_bytes(),
    ));
    let mut st = steward.private("person-a");
    steward
        .enrol(&mut st, "device-a", unit_for_outbox.seal_key().public())
        .unwrap();
    let mut ledgers = Vec::new();
    let mut grants = Vec::new();
    for n in 1..=3u8 {
        let request = RestoreRequest::sign(
            &steward.identity_of("device-a"),
            &steward.realm_id,
            &tag,
            "device-a",
            unit_for_outbox.install_marker().as_bytes(),
            &[n; RESTORE_NONCE_LEN],
        )
        .unwrap();
        let grant = st
            .issue_restore_grant(&steward.key, &steward.roster(), &request, LEDGER, |b| {
                ledgers.push(b.to_vec());
                Ok(())
            })
            .unwrap();
        grants.push(grant.to_bytes());
    }
    targets.push(canonical(
        "restore-grant",
        grants,
        RestoreGrant::from_bytes,
        |g| g.to_bytes(),
    ));

    // The restore ledger: the body is mutated and signed again, so the layout and bound checks are what is exercised. A
    // refused ledger changes nothing, and an accepted one exports to bytes that load again to the same export.
    let certs = steward.certs();
    let tail = 4 + 64;
    let bodies: Vec<Vec<u8>> = ledgers
        .iter()
        .map(|l| l[..l.len() - tail].to_vec())
        .collect();
    targets.push(ledger_target(
        "restore-ledger-body",
        bodies,
        steward.private("person-a"),
        certs.clone(),
        &steward.key,
    ));
    targets.push(Target {
        name: "restore-ledger-raw",
        seeds: ledgers,
        check: {
            let (certs, tag_state) = (certs.clone(), steward.private("person-a"));
            Box::new(move |b| {
                let mut s = tag_state.clone();
                Ok(s.import_restore_ledger(b, &certs).is_ok())
            })
        },
    });

    // The outbox state: opened from bytes that are not what it wrote.
    let states = vec![disk.bytes().unwrap(), {
        let d = MemoryDurable::new();
        Outbox::create(d.clone(), &test_unit()).unwrap();
        d.bytes().unwrap()
    }];
    targets.push(Target {
        name: "outbox-state",
        seeds: states,
        check: Box::new(|b| {
            let disk = MemoryDurable::new();
            disk.put_raw(b.to_vec());
            let unit = test_unit();
            match Outbox::open(disk.clone(), &unit, Some(&unit.install_marker())) {
                Ok(_) => Ok(true),
                Err(_) => {
                    // A refused state is not rewritten.
                    if disk.bytes().as_deref() == Some(b) {
                        Ok(false)
                    } else {
                        Err("a refused state was rewritten".into())
                    }
                }
            }
        }),
    });
    targets
}

/// The ledger target: bodies are signed by `signer_key` and imported into a fresh state of the same partition.
fn ledger_target(
    name: &'static str,
    bodies: Vec<Vec<u8>>,
    fresh: PartitionState,
    certs: CertStore,
    signer_key: &'static StewardSigner,
) -> Target {
    Target {
        name,
        seeds: bodies,
        check: Box::new(move |body| {
            let signed = PartitionState::sign_restore_ledger_for_tests(signer_key, body.to_vec());
            let mut st = fresh.clone();
            let before = st.export_restore_ledger(signer_key);
            match st.import_restore_ledger(&signed, &certs) {
                Err(_) => {
                    if st.export_restore_ledger(signer_key) == before {
                        Ok(false)
                    } else {
                        Err("a refused ledger changed the state".into())
                    }
                }
                Ok(()) => {
                    let exported = st.export_restore_ledger(signer_key);
                    let mut again = fresh.clone();
                    again
                        .import_restore_ledger(&exported, &certs)
                        .map_err(|e| format!("an exported ledger did not load again: {e}"))?;
                    if again.export_restore_ledger(signer_key) == exported {
                        Ok(true)
                    } else {
                        Err("a loaded ledger exported differently".into())
                    }
                }
            }
        }),
    }
}

fn run(
    target: &Target,
    budget: Budget,
    seed: u64,
    out: Option<&std::path::Path>,
) -> (u64, u64, u64) {
    let mut rng = Rng(seed ^ 0x9e37_79b9_7f4a_7c15);
    let mut pool = target.seeds.clone();
    let (mut tried, mut accepted, mut failures) = (0u64, 0u64, 0u64);
    // The seeds themselves are accepted, or the target would test nothing (the raw ledger is the exception: it is signed
    // for a different state).
    let start = Instant::now();
    loop {
        match budget {
            Budget::Seconds(s) if start.elapsed() >= Duration::from_secs(s) => break,
            Budget::Count(n) if tried >= n => break,
            _ => {}
        }
        let input = mutate(&mut rng, &pool);
        tried += 1;
        let began = Instant::now();
        let result = catch_unwind(AssertUnwindSafe(|| (target.check)(&input)));
        // A call that took long is run once more: a stall of the whole process (the machine was busy) is not a hang.
        let slow = began.elapsed() > Duration::from_secs(2) && {
            let again = Instant::now();
            let _ = catch_unwind(AssertUnwindSafe(|| (target.check)(&input)));
            again.elapsed() > Duration::from_secs(2)
        };
        let problem = match result {
            Err(_) => Some("panicked".to_string()),
            Ok(Err(why)) => Some(why),
            Ok(Ok(yes)) => {
                if yes {
                    accepted += 1;
                    if pool.len() < 512 && !pool.contains(&input) {
                        pool.push(input.clone());
                    }
                }
                slow.then(|| "took more than two seconds".to_string())
            }
        };
        if let Some(why) = problem {
            failures += 1;
            if let Some(dir) = out {
                let _ = std::fs::create_dir_all(dir);
                let _ = std::fs::write(
                    dir.join(format!("crash-{}-{failures}.bin", target.name)),
                    &input,
                );
                let _ = std::fs::write(
                    dir.join(format!("crash-{}-{failures}.txt", target.name)),
                    why.as_bytes(),
                );
            }
            eprintln!("{}: {why} ({} bytes)", target.name, input.len());
            if failures >= 5 {
                break;
            }
        }
    }
    if let Some(dir) = out {
        let corpus = dir.join(format!("corpus-{}", target.name));
        let _ = std::fs::create_dir_all(&corpus);
        for (i, c) in pool.iter().enumerate().take(64) {
            let _ = std::fs::write(corpus.join(format!("{i:03}.bin")), c);
        }
    }
    (tried, accepted, failures)
}

#[derive(Clone, Copy)]
enum Budget {
    Seconds(u64),
    Count(u64),
}

/// `D1_FUZZ_REPLAY=<file>` runs one saved input (`crash-<target>-<n>.bin`) against its target and prints what happened.
fn replay(path: &str) {
    let name = std::path::Path::new(path)
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let input = std::fs::read(path).unwrap();
    for target in targets() {
        if name.contains(&format!("crash-{}-", target.name))
            && !name.contains(&format!("crash-{}-ledger", target.name))
        {
            let began = Instant::now();
            let result = catch_unwind(AssertUnwindSafe(|| (target.check)(&input)));
            eprintln!(
                "{name}: {} bytes, {:?} in {:?}",
                input.len(),
                result.map_err(|_| "panicked"),
                began.elapsed()
            );
            return;
        }
    }
    panic!("no target for {name}");
}

#[test]
fn every_decoder_survives_mutations_of_valid_encodings() {
    if let Ok(path) = std::env::var("D1_FUZZ_REPLAY") {
        replay(&path);
        return;
    }
    let budget = match std::env::var("D1_FUZZ_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        Some(s) => Budget::Seconds(s),
        None => Budget::Count(1500),
    };
    let seed = std::env::var("D1_FUZZ_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0x5eed_u64);
    let out = std::env::var("D1_FUZZ_OUT")
        .ok()
        .map(std::path::PathBuf::from);
    let mut summary: BTreeMap<&str, (u64, u64, u64)> = BTreeMap::new();
    let mut failed = false;
    for target in targets() {
        // Every seed is accepted by its own decoder (except the raw ledger, signed for another state).
        if target.name != "restore-ledger-raw" {
            for seed_input in &target.seeds {
                assert_eq!(
                    (target.check)(seed_input),
                    Ok(true),
                    "{}: a seed is not accepted",
                    target.name
                );
            }
        }
        let result = run(&target, budget, seed, out.as_deref());
        eprintln!(
            "{:<24} tried {:>9} accepted {:>8} failures {}",
            target.name, result.0, result.1, result.2
        );
        failed |= result.2 > 0;
        summary.insert(target.name, result);
    }
    if let Some(dir) = &out {
        let _ = std::fs::create_dir_all(dir);
        let text: String = summary
            .iter()
            .map(|(n, (t, a, f))| format!("{n} tried={t} accepted={a} failures={f}\n"))
            .collect();
        let _ = std::fs::write(dir.join("summary.txt"), text);
    }
    assert!(!failed, "a decoder panicked, hung or broke an invariant");
}
