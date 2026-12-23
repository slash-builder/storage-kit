//! The steward certificate in use: which grants count, what a revocation or a fault takes back, and that none of it
//! depends on a clock or on the order facts arrive in.
//!
//! Needs the `test-support` feature: it builds grants by hand (`EpochGrant::issue_for_tests`), as no public constructor can.
#![cfg(feature = "test-support")]

mod common;

use common::{certified, signer, Steward, LEDGER};
use std::sync::{Arc, Mutex};
use storage_kit::d1::*;

const NAME: &str = "person:person-a/private";

fn spec(st: &PartitionState, epoch_id: u64, ledger_seq: u64, gen: u32) -> GrantSpec<'static> {
    GrantSpec {
        tag: *st.tag(),
        partition: NAME,
        epoch_id,
        ledger_seq,
        gen,
    }
}

fn private(steward: &Steward) -> PartitionState {
    steward.private("person-a")
}

#[test]
fn a_grant_stays_valid_after_its_certificate_is_superseded() {
    // Serial 1 grants epoch 1. The realm root then certifies a new steward (serial 2). Nothing revokes serial 1, so a
    // device that enrols late, or is restored, or was offline, still takes the old grant, in either order.
    let steward = Steward::new();
    let mut st = private(&steward);
    let successor = certified(&steward.root, &steward.realm_id, 2);
    for successor_first in [false, true] {
        let mut ring = steward.keyring(DeviceSealKey::generate().unwrap());
        steward
            .enrol(
                &mut st,
                &format!("device-a-{successor_first}"),
                ring.public(),
            )
            .unwrap();
        let old = EpochGrant::issue_for_tests(
            &steward.key,
            &spec(&st, 1, LEDGER, 0),
            &ring.public(),
            &st.epoch_key(&steward.realm),
        )
        .unwrap();
        let new = EpochGrant::issue_for_tests(
            &successor,
            &spec(&st, 2, LEDGER + 1, 0),
            &ring.public(),
            &st.epoch_key_for(&steward.realm, 2),
        )
        .unwrap();
        if successor_first {
            ring.add_certificate(successor.cert()).unwrap();
            assert_eq!(ring.accept(&new).unwrap(), GrantOutcome::Accepted);
            assert_eq!(ring.accept(&old).unwrap(), GrantOutcome::Accepted);
        } else {
            assert_eq!(ring.accept(&old).unwrap(), GrantOutcome::Accepted);
            ring.add_certificate(successor.cert()).unwrap();
            assert_eq!(ring.accept(&new).unwrap(), GrantOutcome::Accepted);
        }
        // Both certificates still count: superseding is not revoking.
        assert!(ring.holds(NAME, 1) && ring.holds(NAME, 2));
        assert!(matches!(ring.certificates().status(1), CertStatus::Live(_)));
        // Replaying the old grant, as any number of later arrivals would, keeps working.
        assert_eq!(ring.accept(&old).unwrap(), GrantOutcome::Accepted);
    }
}

#[test]
fn grant_acceptance_is_a_function_of_the_facts_held_and_reads_no_clock() {
    // There is no clock parameter to misuse, and nothing reads one: the files that decide whether a grant counts name no
    // time source and no validity window.
    let root = env!("CARGO_MANIFEST_DIR");
    for file in ["src/d1/cert.rs", "src/d1/grant.rs", "src/d1/partition.rs"] {
        let src = std::fs::read_to_string(format!("{root}/{file}")).unwrap();
        let code: String = src
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        for banned in [
            "now_unix",
            "SystemTime",
            "Instant",
            "UNIX_EPOCH",
            "not_before",
            "not_after",
            "OffsetDateTime",
        ] {
            assert!(!code.contains(banned), "{file} mentions `{banned}`");
        }
    }
    // And the same grant gives the same answer however often and whenever it is offered.
    let steward = Steward::new();
    let mut st = private(&steward);
    let mut ring = steward.onboard(&mut st, "device-a");
    let g = st
        .grant_epoch(&steward.realm, &steward.key, LEDGER, "device-a", 1)
        .unwrap();
    for _ in 0..3 {
        assert_eq!(ring.accept(&g).unwrap(), GrantOutcome::Accepted);
    }
}

/// A second steward key the realm root certified (serial 2), and the grant it issues for a far epoch with an epoch key
/// the realm never derived.
fn far_epoch_grant(
    steward: &Steward,
    st: &PartitionState,
    to: &DeviceSealPublic,
) -> (StewardSigner, EpochGrant, KEpoch) {
    let second = certified(&steward.root, &steward.realm_id, 2);
    let other_key = KEpoch::from_bytes([0xEE; 32]);
    let g =
        EpochGrant::issue_for_tests(&second, &spec(st, 9, LEDGER + 50, 0), to, &other_key).unwrap();
    (second, g, other_key)
}

#[test]
fn a_revoked_certificates_grants_are_refused_and_taken_back_and_the_write_floor_returns() {
    let steward = Steward::new();
    let mut st = private(&steward);
    let mut ring = steward.onboard(&mut st, "device-a");
    let honest = st.seal(&steward.realm, b"honest").unwrap();
    let (second, g9, other_key) = far_epoch_grant(&steward, &st, &ring.public());

    // Before the revocation the grant is authentic as far as the device can tell: it takes it, and the write floor moves to epoch 9.
    ring.add_certificate(second.cert()).unwrap();
    assert_eq!(ring.accept(&g9).unwrap(), GrantOutcome::Accepted);
    assert_eq!(ring.latest_epoch(NAME), Some(9));
    assert!(matches!(
        ring.seal_for_tag(st.tag(), 1, b"x"),
        Err(D1Error::EpochBelowMinimum { .. })
    ));
    let under_other_key = ring.seal(NAME, 9, b"under the far key").unwrap();
    assert!(under_other_key.open(&other_key).is_ok());

    // The realm root revokes serial 2. The grant and its key are gone, the name stays bound to the honest tag, and the
    // device writes at its honest epoch again.
    let effect = ring.apply_revocation(&steward.revocation(2, 3)).unwrap();
    assert_eq!(
        effect,
        RevocationEffect {
            newly_revoked: true,
            epochs_dropped: 1
        }
    );
    assert!(!ring.holds(NAME, 9));
    assert_eq!(ring.latest_epoch(NAME), Some(1));
    assert_eq!(ring.tag_of(NAME), Some(*st.tag()));
    assert!(matches!(
        ring.seal(NAME, 9, b"x"),
        Err(D1Error::KeyMissing(_))
    ));
    let fresh = ring.seal(NAME, 1, b"honest again").unwrap();
    assert_eq!(&*ring.open(&fresh).unwrap(), b"honest again");
    assert_eq!(&*ring.open(&honest).unwrap(), b"honest");
    assert!(fresh.open(&other_key).is_err());

    // New grants under the revoked certificate are refused, the certificate cannot be re-added to life, and a replay of
    // the very same grant stays refused.
    assert_eq!(
        ring.accept(&g9).unwrap_err(),
        D1Error::RevokedCertificate(2)
    );
    ring.add_certificate(second.cert()).unwrap();
    assert_eq!(
        ring.accept(&g9).unwrap_err(),
        D1Error::RevokedCertificate(2)
    );
    assert_eq!(
        g9.verify(&ring.certificates()).unwrap_err(),
        D1Error::RevokedCertificate(2)
    );
    assert!(!ring.holds(NAME, 9));
    // Idempotent.
    let again = ring.apply_revocation(&steward.revocation(2, 3)).unwrap();
    assert_eq!(
        again,
        RevocationEffect {
            newly_revoked: false,
            epochs_dropped: 0
        }
    );
    // The honest steward is untouched.
    let g2 = st
        .grant_epoch(&steward.realm, &steward.key, LEDGER + 1, "device-a", 1)
        .unwrap();
    assert_eq!(ring.accept(&g2).unwrap(), GrantOutcome::Accepted);
}

#[test]
fn a_name_a_revoked_certificate_bound_is_released_with_its_keys() {
    // The second steward names the partition under another tag, and the first steward's grant says otherwise. Both are
    // held and neither counts. After the revocation the honest grant counts, and the name means the honest tag.
    let steward = Steward::new();
    let st = private(&steward);
    let mut ring = steward.keyring(DeviceSealKey::generate().unwrap());
    let second = certified(&steward.root, &steward.realm_id, 2);
    ring.add_certificate(second.cert()).unwrap();
    let other_tag = PartitionTag::from_bytes([0x77; 16]);
    let bogus = EpochGrant::issue_for_tests(
        &second,
        &GrantSpec {
            tag: other_tag,
            ..spec(&st, 1, LEDGER, 0)
        },
        &ring.public(),
        &KEpoch::from_bytes([0xEE; 32]),
    )
    .unwrap();
    assert_eq!(ring.accept(&bogus).unwrap(), GrantOutcome::Accepted);
    let mut roster_state = private(&steward);
    steward
        .enrol(&mut roster_state, "device-a", ring.public())
        .unwrap();
    let honest = roster_state
        .grant_epoch(&steward.realm, &steward.key, LEDGER, "device-a", 1)
        .unwrap();
    assert!(matches!(
        ring.accept(&honest).unwrap_err(),
        D1Error::InvalidGrant(m) if m.contains("already bound")
    ));
    // Both grants are held, neither counts while the other does, and the name is bound to neither tag.
    assert_eq!(ring.tag_of(NAME), None);
    ring.apply_revocation(&steward.revocation(2, 3)).unwrap();
    // With the second certificate revoked the honest grant counts again, without being offered again.
    assert_eq!(ring.tag_of(NAME), Some(*st.tag()));
    assert_eq!(ring.accept(&honest).unwrap(), GrantOutcome::Accepted);
    assert_eq!(ring.tag_of(NAME), Some(*st.tag()));
}

const SEED: [u8; 32] = [0x61; 32];

#[test]
fn a_key_granted_under_two_certificates_survives_the_revocation_of_one_and_the_generation_never_goes_back(
) {
    let steward = Steward::new();
    let mut st = private(&steward);
    let public = DeviceSealKey::from_bytes(SEED).public();
    steward.enrol(&mut st, "device-a", public).unwrap();
    let second = certified(&steward.root, &steward.realm_id, 2);
    let k = st.epoch_key(&steward.realm);
    let issue = |who: &StewardSigner, seq, gen| {
        EpochGrant::issue_for_tests(who, &spec(&st, 1, seq, gen), &public, &k).unwrap()
    };
    // Serial 1 granted generation 1 at ledger 5; serial 2 granted generation 2 at ledger 9 (the newer one wins).
    let (a, b) = (issue(&steward.key, 5, 1), issue(&second, 9, 2));
    for revoked_second in [true, false] {
        let mut ring = steward.keyring(DeviceSealKey::from_bytes(SEED));
        ring.add_certificate(second.cert()).unwrap();
        ring.accept(&a).unwrap();
        ring.accept(&b).unwrap();
        assert_eq!(ring.granted_gen(st.tag(), 1), Some(2));
        let gone = if revoked_second { 2 } else { 1 };
        let effect = ring.apply_revocation(&steward.revocation(gone, 3)).unwrap();
        // The key stays (another certificate still stands behind it).
        assert_eq!(effect.epochs_dropped, 0);
        assert!(ring.holds(NAME, 1));
        if revoked_second {
            // The certificate that carried generation 2 is revoked: the generation does not fall back to 1, which the
            // steward has retired. The device has no generation to write with until a grant under a certificate that counts
            // brings one at least as high.
            assert_eq!(ring.granted_gen(st.tag(), 1), None);
            let reissue = issue(&steward.key, 20, 2);
            assert_eq!(ring.accept(&reissue).unwrap(), GrantOutcome::Accepted);
            assert_eq!(ring.granted_gen(st.tag(), 1), Some(2));
        } else {
            // The older generation's certificate is revoked: the newest generation stands.
            assert_eq!(ring.granted_gen(st.tag(), 1), Some(2));
        }
        // A later grant under the revoked serial neither adds nor moves anything.
        let late = if revoked_second {
            issue(&second, 99, 9)
        } else {
            issue(&steward.key, 99, 9)
        };
        assert!(ring.accept(&late).is_err());
        assert_eq!(ring.granted_gen(st.tag(), 1), Some(2));
    }
}

#[test]
fn the_outcome_does_not_depend_on_the_order_certificate_revocation_and_grant_arrive_in() {
    // Three facts about serial 2: its certificate, the root's revocation of it, and a grant under it. In every order the
    // device ends up holding nothing from it, and refusing it.
    let steward = Steward::new();
    let mut st = private(&steward);
    let public = DeviceSealKey::from_bytes(SEED).public();
    steward.enrol(&mut st, "device-a", public).unwrap();
    let second = certified(&steward.root, &steward.realm_id, 2);
    let g = EpochGrant::issue_for_tests(
        &second,
        &spec(&st, 9, LEDGER, 0),
        &public,
        &KEpoch::from_bytes([0xEE; 32]),
    )
    .unwrap();
    let revocation = steward.revocation(2, 3);
    let orders: [[u8; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    for order in orders {
        let mut ring = steward.keyring(DeviceSealKey::from_bytes(SEED));
        for step in order {
            match step {
                0 => {
                    ring.add_certificate(second.cert()).unwrap();
                }
                1 => {
                    ring.apply_revocation(&revocation).unwrap();
                }
                _ => {
                    // Accepted before the revocation, awaiting before the certificate, refused after.
                    let _ = ring.accept(&g);
                }
            }
        }
        assert!(!ring.holds(NAME, 9), "{order:?}");
        assert_eq!(ring.latest_epoch(NAME), None, "{order:?}");
        assert_eq!(ring.tag_of(NAME), None, "{order:?}");
        assert!(ring.certificates().is_revoked(2), "{order:?}");
        assert!(
            ring.accept(&g).is_err() || !ring.holds(NAME, 9),
            "{order:?}"
        );
        assert!(matches!(ring.certificates().status(2), CertStatus::Revoked));
    }
}

#[test]
fn only_the_pinned_root_can_revoke_and_a_wrong_revocation_changes_nothing() {
    let steward = Steward::new();
    let mut st = private(&steward);
    let mut ring = steward.onboard(&mut st, "device-a");
    let wrong = [
        // The steward cannot revoke itself, nor can another root.
        StewardCertRevocation::issue(&signer(), &steward.realm_id, 1, 2),
        // The right root, for another realm.
        StewardCertRevocation::issue(&steward.root, &[9; 32], 1, 2),
    ];
    for r in &wrong {
        assert!(ring.apply_revocation(r).is_err());
    }
    assert!(!ring.certificates().is_revoked(1));
    assert!(ring.holds(NAME, 1));
    // A revocation of a serial nobody holds is remembered: the certificate is refused if it ever shows up.
    let effect = ring.apply_revocation(&steward.revocation(77, 78)).unwrap();
    assert_eq!(effect.epochs_dropped, 0);
    let late = certified(&steward.root, &steward.realm_id, 77);
    ring.add_certificate(late.cert()).unwrap();
    assert!(matches!(
        ring.certificates().status(77),
        CertStatus::Revoked
    ));
}

#[test]
fn two_valid_certificates_with_one_serial_drop_what_stood_on_it_and_raise_an_alert() {
    let steward = Steward::new();
    let mut st = private(&steward);
    let public = DeviceSealKey::from_bytes(SEED).public();
    steward.enrol(&mut st, "device-a", public).unwrap();
    let first = certified(&steward.root, &steward.realm_id, 4);
    let rival = certified(&steward.root, &steward.realm_id, 4);
    assert_ne!(first.cert(), rival.cert());
    let g = EpochGrant::issue_for_tests(
        &first,
        &spec(&st, 1, LEDGER, 0),
        &public,
        &st.epoch_key(&steward.realm),
    )
    .unwrap();
    let honest = EpochGrant::issue_for_tests(
        &steward.key,
        &spec(&st, 2, LEDGER, 0),
        &public,
        &st.epoch_key_for(&steward.realm, 2),
    )
    .unwrap();

    let alerts: Arc<Mutex<Vec<CertAlert>>> = Arc::default();
    let mut ring = steward.keyring(DeviceSealKey::from_bytes(SEED));
    let sink = Arc::clone(&alerts);
    ring.add_certificate_alert_hook(move |a| sink.lock().unwrap().push(*a));
    ring.add_certificate(first.cert()).unwrap();
    assert_eq!(ring.accept(&g).unwrap(), GrantOutcome::Accepted);
    assert_eq!(ring.accept(&honest).unwrap(), GrantOutcome::Accepted);
    assert!(alerts.lock().unwrap().is_empty());

    assert_eq!(
        ring.add_certificate(rival.cert()).unwrap(),
        CertAdded::SerialFaulted
    );
    assert_eq!(
        *alerts.lock().unwrap(),
        vec![CertAlert::SerialFaulted { serial: 4 }]
    );
    // What rested on serial 4 is gone, what rested on serial 1 is not, and nothing under serial 4 is taken again.
    assert!(!ring.holds(NAME, 1));
    assert!(ring.holds(NAME, 2));
    assert_eq!(ring.accept(&g).unwrap_err(), D1Error::FaultedCertificate(4));
    assert_eq!(
        g.verify(&ring.certificates()).unwrap_err(),
        D1Error::FaultedCertificate(4)
    );
    // A fault is not healed by offering either certificate again, and both are held, so offering either changes nothing.
    assert_eq!(
        ring.add_certificate(first.cert()).unwrap(),
        CertAdded::AlreadyHeld
    );
    assert_eq!(
        ring.add_certificate(rival.cert()).unwrap(),
        CertAdded::AlreadyHeld
    );
    assert_eq!(ring.accept(&g).unwrap_err(), D1Error::FaultedCertificate(4));
    assert_eq!(alerts.lock().unwrap().len(), 1);
}

#[test]
fn a_faulted_serial_keeps_both_certificates_and_offers_both_so_every_replica_reaches_the_same_state(
) {
    let steward = Steward::new();
    let mut st = private(&steward);
    let public = DeviceSealKey::from_bytes(SEED).public();
    steward.enrol(&mut st, "device-a", public).unwrap();
    let first = certified(&steward.root, &steward.realm_id, 4);
    let rival = certified(&steward.root, &steward.realm_id, 4);
    let both = |c: &CertStore| -> Vec<Vec<u8>> {
        c.certificates().map(|c| c.to_bytes().to_vec()).collect()
    };
    let g = EpochGrant::issue_for_tests(
        &first,
        &spec(&st, 1, LEDGER, 0),
        &public,
        &st.epoch_key(&steward.realm),
    )
    .unwrap();

    // Two replicas see the clash in opposite orders. Each keeps both certificates (and the honest one), and what each
    // would offer a peer is the same list.
    let mut a = steward.keyring(DeviceSealKey::from_bytes(SEED));
    let mut b = steward.keyring(DeviceSealKey::from_bytes(SEED));
    for c in [first.cert(), rival.cert()] {
        a.add_certificate(c).unwrap();
    }
    for c in [rival.cert(), first.cert()] {
        b.add_certificate(c).unwrap();
    }
    assert_eq!(both(&a.certificates()), both(&b.certificates()));
    assert_eq!(both(&a.certificates()).len(), 3, "serial 1, and both for 4");
    for ring in [&a, &b] {
        assert_eq!(ring.certificates().certificates_for(4).count(), 2);
        assert_eq!(ring.certificates().status(4), CertStatus::Faulted);
        assert_eq!(
            ring.certificates().faulted_serials().collect::<Vec<_>>(),
            vec![4]
        );
    }

    // A replica that only ever saw the first certificate trusts it and holds a key under it. Offered everything `b` holds,
    // it reaches the same faulted state, drops what stood on serial 4, and raises its alert once.
    let alerts: Arc<Mutex<Vec<CertAlert>>> = Arc::default();
    let mut c = steward.keyring(DeviceSealKey::from_bytes(SEED));
    let sink = Arc::clone(&alerts);
    c.add_certificate_alert_hook(move |a| sink.lock().unwrap().push(*a));
    c.add_certificate(first.cert()).unwrap();
    assert_eq!(c.accept(&g).unwrap(), GrantOutcome::Accepted);
    assert!(c.holds(NAME, 1));
    for offered in b.certificates().certificates() {
        c.add_certificate(offered).unwrap();
    }
    assert_eq!(c.certificates().status(4), CertStatus::Faulted);
    assert!(!c.holds(NAME, 1));
    assert_eq!(both(&c.certificates()), both(&b.certificates()));
    assert_eq!(
        *alerts.lock().unwrap(),
        vec![CertAlert::SerialFaulted { serial: 4 }]
    );

    // A replica that is handed only the clashing pair, in either order, is faulted too, with one alert.
    for pair in [[first.cert(), rival.cert()], [rival.cert(), first.cert()]] {
        let mut d = steward.keyring(DeviceSealKey::from_bytes(SEED));
        let seen = Arc::new(Mutex::new(0usize));
        let sink = Arc::clone(&seen);
        d.add_certificate_alert_hook(move |_| *sink.lock().unwrap() += 1);
        for cert in pair {
            d.add_certificate(cert).unwrap();
        }
        assert_eq!(d.certificates().status(4), CertStatus::Faulted);
        assert_eq!(*seen.lock().unwrap(), 1);
    }

    // A certificate that does not verify is not kept and does not fault anything.
    let mut tampered = first.cert().clone();
    tampered.signature[0] ^= 1;
    let mut e = steward.keyring(DeviceSealKey::from_bytes(SEED));
    e.add_certificate(first.cert()).unwrap();
    assert!(e.add_certificate(&tampered).is_err());
    assert_eq!(e.certificates().certificates_for(4).count(), 1);
    assert!(matches!(e.certificates().status(4), CertStatus::Live(_)));
}

#[test]
fn a_batch_reports_what_waits_what_is_refused_and_what_is_taken() {
    let steward = Steward::new();
    let mut st = private(&steward);
    let mut ring = steward.keyring(DeviceSealKey::from_bytes(SEED));
    steward.enrol(&mut st, "device-a", ring.public()).unwrap();
    let revoked = certified(&steward.root, &steward.realm_id, 2);
    let unknown = certified(&steward.root, &steward.realm_id, 3);
    ring.add_certificate(revoked.cert()).unwrap();
    ring.apply_revocation(&steward.revocation(2, 3)).unwrap();
    let k = st.epoch_key(&steward.realm);
    let mk = |who: &StewardSigner| {
        EpochGrant::issue_for_tests(who, &spec(&st, 1, LEDGER, 0), &ring.public(), &k).unwrap()
    };
    let batch = [mk(&steward.key), mk(&revoked), mk(&unknown)];
    let report = ring.accept_all(&batch).unwrap();
    assert_eq!(report.accepted, 1);
    assert_eq!(report.awaiting_certificate, 1);
    assert_eq!(report.refused, vec![D1Error::RevokedCertificate(2)]);
}

#[test]
fn a_replica_that_learned_a_revocation_passes_it_on_and_a_peer_built_from_the_offered_facts_is_in_the_same_state_in_every_order(
) {
    // A device holds the setup certificate (serial 1), a second steward's certificate (serial 7) and the root's revocation
    // of serial 7. A peer is given exactly what that device offers (`certificates()` and `revocations()`), one fact at a
    // time, in every order of three facts: in every order it ends holding the same facts, counts serial 1 and not
    // serial 7, takes the honest grant and refuses the grant under serial 7.
    let steward = Steward::new();
    let mut st = private(&steward);
    let public = DeviceSealKey::from_bytes(SEED).public();
    steward.enrol(&mut st, "device-a", public).unwrap();
    let second = certified(&steward.root, &steward.realm_id, 7);
    let under_seven = EpochGrant::issue_for_tests(
        &second,
        &spec(&st, 9, LEDGER + 5, 0),
        &public,
        &KEpoch::from_bytes([0xEE; 32]),
    )
    .unwrap();
    let honest = st
        .grant_epoch(&steward.realm, &steward.key, LEDGER, "device-a", 1)
        .unwrap();

    let mut original = steward.keyring(DeviceSealKey::from_bytes(SEED));
    original.add_certificate(second.cert()).unwrap();
    original
        .apply_revocation(&steward.revocation(7, 8))
        .unwrap();
    assert_eq!(original.certificates().revocations().count(), 1);

    #[derive(Clone)]
    enum Fact {
        Cert(StewardCert),
        Revocation(StewardCertRevocation),
    }
    let mut facts: Vec<Fact> = original
        .certificates()
        .certificates()
        .cloned()
        .map(Fact::Cert)
        .collect();
    facts.extend(
        original
            .certificates()
            .revocations()
            .cloned()
            .map(Fact::Revocation),
    );
    assert_eq!(facts.len(), 3);
    let want = |ring: &DeviceKeyring| -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        (
            ring.certificates()
                .certificates()
                .map(|c| c.to_bytes().to_vec())
                .collect(),
            ring.certificates()
                .revocations()
                .map(|r| r.to_bytes().to_vec())
                .collect(),
        )
    };
    let orders: [[usize; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    for order in orders {
        // The peer starts with the pinned root and nothing else: the setup certificate reaches it as one of the facts.
        let mut peer = DeviceKeyring::new(DeviceSealKey::from_bytes(SEED), steward.vk());
        for i in order {
            match &facts[i] {
                Fact::Cert(c) => {
                    peer.add_certificate(c).unwrap();
                }
                Fact::Revocation(r) => {
                    peer.apply_revocation(r).unwrap();
                }
            }
        }
        assert_eq!(want(&peer), want(&original), "{order:?}");
        assert!(matches!(peer.certificates().status(1), CertStatus::Live(_)));
        assert_eq!(peer.certificates().status(7), CertStatus::Revoked);
        assert_eq!(
            peer.accept(&honest).unwrap(),
            GrantOutcome::Accepted,
            "{order:?}"
        );
        assert_eq!(
            peer.accept(&under_seven).unwrap_err(),
            D1Error::RevokedCertificate(7),
            "{order:?}"
        );
        assert!(peer.holds(NAME, 1) && !peer.holds(NAME, 9), "{order:?}");
        assert_eq!(peer.latest_epoch(NAME), Some(1), "{order:?}");
    }
}

#[test]
fn a_root_that_signs_one_certificate_twice_does_not_fault_its_own_serial_and_nothing_resting_on_it_is_taken_back(
) {
    // The realm root signs the same certificate body (serial 5) twice with different nonces; both signatures verify. The
    // second is one certificate, not a clash: the serial stays live and the keys granted under it stay.
    use ed25519_dalek::SigningKey;
    let root = SigningKey::from_bytes(&[0x11; 32]);
    let realm_id: [u8; 32] = std::array::from_fn(|i| 0x80 + i as u8);
    let pinned = RealmRoot::new(&root.verifying_key(), realm_id).unwrap();
    let steward_key = SigningKey::from_bytes(&[0x22; 32]);
    let cert = StewardCert::issue(
        &root,
        &realm_id,
        5,
        &steward_key.verifying_key(),
        &DeviceSealKey::from_bytes([0x55; 32]).public(),
    )
    .unwrap();
    let mut resigned = cert.clone();
    resigned.signature = hex::decode(
        "423a5ec7536bc148e603ee5af48e0d3f682ccd2b23a4e61413d426230fb1beed3ceed8324658bd7debdbf5a3f8b8bf58\
         a5f4d0cb9b6ea011fa5af9787a9d3904",
    )
    .unwrap()
    .try_into()
    .unwrap();
    assert_ne!(resigned.signature, cert.signature);
    let signer = StewardSigner::new(steward_key, cert.clone()).unwrap();

    let public = DeviceSealKey::from_bytes(SEED).public();
    let spec = GrantSpec {
        tag: PartitionTag::from_bytes([0x31; 16]),
        partition: NAME,
        epoch_id: 1,
        ledger_seq: LEDGER,
        gen: 0,
    };
    let grant =
        EpochGrant::issue_for_tests(&signer, &spec, &public, &KEpoch::from_bytes([7; 32])).unwrap();
    for resigned_first in [false, true] {
        let alerts: Arc<Mutex<Vec<CertAlert>>> = Arc::default();
        let mut ring = DeviceKeyring::new(DeviceSealKey::from_bytes(SEED), pinned);
        let sink = Arc::clone(&alerts);
        ring.add_certificate_alert_hook(move |a| sink.lock().unwrap().push(*a));
        let (one, two) = if resigned_first {
            (&resigned, &cert)
        } else {
            (&cert, &resigned)
        };
        assert_eq!(ring.add_certificate(one).unwrap(), CertAdded::New);
        assert_eq!(ring.accept(&grant).unwrap(), GrantOutcome::Accepted);
        assert_eq!(ring.add_certificate(two).unwrap(), CertAdded::AlreadyHeld);
        assert!(matches!(ring.certificates().status(5), CertStatus::Live(_)));
        assert!(
            ring.holds(NAME, 1),
            "nothing resting on the serial is taken back"
        );
        assert_eq!(ring.accept(&grant).unwrap(), GrantOutcome::Accepted);
        assert!(alerts.lock().unwrap().is_empty());
        assert_eq!(ring.certificates().certificates().count(), 1);
        // The offer is the same whichever signature arrived first.
        assert_eq!(
            ring.certificates().certificates().next().unwrap(),
            &cert,
            "the smaller signature is offered"
        );
    }
}

/// Everything a keyring answers about the partition under test, for comparing two keyrings.
#[derive(Debug, PartialEq)]
struct Snapshot {
    tag_of: Option<PartitionTag>,
    holds: bool,
    latest_epoch: Option<u64>,
    granted_gen: Option<u32>,
    opens_honest_block: bool,
    can_seal: bool,
}

fn snapshot(ring: &DeviceKeyring, st: &PartitionState, honest_block: &D1Block) -> Snapshot {
    Snapshot {
        tag_of: ring.tag_of(NAME),
        holds: ring.holds(NAME, 1),
        latest_epoch: ring.latest_epoch_for_tag(st.tag()),
        granted_gen: ring.granted_gen(st.tag(), 1),
        opens_honest_block: ring.open(honest_block).is_ok(),
        can_seal: ring.seal_for_tag(st.tag(), 1, b"x").is_ok(),
    }
}

/// Every order of `n` items.
fn permutations(n: usize) -> Vec<Vec<usize>> {
    if n == 0 {
        return vec![vec![]];
    }
    let mut out = Vec::new();
    for rest in permutations(n - 1) {
        for at in 0..=rest.len() {
            let mut p = rest.clone();
            p.insert(at, n - 1);
            out.push(p);
        }
    }
    out
}

#[test]
fn a_conflicting_grant_from_a_certificate_that_is_later_revoked_leaves_the_same_keyring_in_every_order(
) {
    // A certified steward key (serial 7) grants this device a different key for the slot the honest steward granted, or
    // the same name under another tag. The facts: the certificate, that grant, the honest grant, and the root's
    // revocation of serial 7. In every order of the four, nothing offered again, the device holds exactly the honest key
    // and the keyring is the one the honest grant alone gives: it is not left holding nothing until the honest grant is
    // offered again.
    let steward = Steward::new();
    let mut st = private(&steward);
    let public = DeviceSealKey::from_bytes(SEED).public();
    steward.enrol(&mut st, "device-a", public).unwrap();
    let honest = st
        .grant_epoch(&steward.realm, &steward.key, LEDGER, "device-a", 1)
        .unwrap();
    let honest_block = st.seal(&steward.realm, b"honest").unwrap();
    let second_steward = certified(&steward.root, &steward.realm_id, 7);
    let other_key = KEpoch::from_bytes([0xEE; 32]);
    let same_slot =
        EpochGrant::issue_for_tests(&second_steward, &spec(&st, 1, 5, 0), &public, &other_key)
            .unwrap();
    let fake_tag = PartitionTag::from_bytes([0x42; 16]);
    let rebind = EpochGrant::issue_for_tests(
        &second_steward,
        &GrantSpec {
            tag: fake_tag,
            ..spec(&st, 1, 5, 0)
        },
        &public,
        &other_key,
    )
    .unwrap();
    let revocation = steward.revocation(7, 8);

    let mut alone = steward.keyring(DeviceSealKey::from_bytes(SEED));
    alone.accept(&honest).unwrap();
    let want = snapshot(&alone, &st, &honest_block);
    assert!(want.holds && want.opens_honest_block && want.can_seal);

    for their_grant in [&same_slot, &rebind] {
        for order in permutations(4) {
            let mut ring = steward.keyring(DeviceSealKey::from_bytes(SEED));
            for step in &order {
                match step {
                    0 => {
                        ring.add_certificate(second_steward.cert()).unwrap();
                    }
                    1 => {
                        let _ = ring.accept(their_grant);
                    }
                    2 => {
                        let _ = ring.accept(&honest);
                    }
                    _ => {
                        ring.apply_revocation(&revocation).unwrap();
                    }
                }
            }
            assert_eq!(snapshot(&ring, &st, &honest_block), want, "{order:?}");
            assert_eq!(ring.latest_epoch(NAME), Some(1), "{order:?}");
        }
    }
}

#[test]
fn before_the_revocation_the_disputed_slot_is_the_same_in_either_order_and_after_it_the_honest_grant_counts_without_being_offered_again(
) {
    let steward = Steward::new();
    let mut st = private(&steward);
    let public = DeviceSealKey::from_bytes(SEED).public();
    steward.enrol(&mut st, "device-a", public).unwrap();
    let honest = st
        .grant_epoch(&steward.realm, &steward.key, LEDGER, "device-a", 1)
        .unwrap();
    let honest_block = st.seal(&steward.realm, b"honest").unwrap();
    let second_steward = certified(&steward.root, &steward.realm_id, 7);
    let other_key = KEpoch::from_bytes([0xEE; 32]);
    let theirs =
        EpochGrant::issue_for_tests(&second_steward, &spec(&st, 1, 5, 0), &public, &other_key)
            .unwrap();

    let mut states = Vec::new();
    for order in [[&honest, &theirs], [&theirs, &honest]] {
        let mut ring = steward.keyring(DeviceSealKey::from_bytes(SEED));
        ring.add_certificate(second_steward.cert()).unwrap();
        assert_eq!(ring.accept(order[0]).unwrap(), GrantOutcome::Accepted);
        assert!(ring.accept(order[1]).is_err());
        states.push(snapshot(&ring, &st, &honest_block));
        // The disputed epoch holds no key, but it is still the write floor, so the device does not write below it.
        assert!(!ring.holds(NAME, 1));
        assert_eq!(ring.latest_epoch_for_tag(st.tag()), Some(1));
        // The root revokes the certificate that disputes it: the honest key is back, with nothing offered again.
        let effect = ring.apply_revocation(&steward.revocation(7, 8)).unwrap();
        assert_eq!(effect.epochs_dropped, 0, "nothing had a key to lose");
        assert!(ring.holds(NAME, 1));
        assert!(ring.open(&honest_block).is_ok());
    }
    assert_eq!(states[0], states[1]);
    assert!(!states[0].holds && !states[0].opens_honest_block && !states[0].can_seal);
}

#[test]
fn a_generation_a_revocation_took_away_is_not_replaced_by_an_older_one_whatever_the_order() {
    // Serial 1 carried generation 1, serial 7 generation 2. Once serial 7 is revoked the device is not told generation 1:
    // it is told it has none, until a grant under a certificate that counts brings generation 2 or more. A grant under
    // serial 7 that only arrives after its revocation was never held, so it moves nothing.
    let steward = Steward::new();
    let mut st = private(&steward);
    let public = DeviceSealKey::from_bytes(SEED).public();
    steward.enrol(&mut st, "device-a", public).unwrap();
    steward.bump(&mut st, "device-a").unwrap();
    let k = st.epoch_key(&steward.realm);
    let g1 = EpochGrant::issue_for_tests(&steward.key, &spec(&st, 1, 10, 1), &public, &k).unwrap();
    let other = certified(&steward.root, &steward.realm_id, 7);
    let g2 = EpochGrant::issue_for_tests(&other, &spec(&st, 1, 20, 2), &public, &k).unwrap();
    let revocation = steward.revocation(7, 8);

    let mut ring = steward.keyring(DeviceSealKey::from_bytes(SEED));
    ring.add_certificate(other.cert()).unwrap();
    ring.accept(&g1).unwrap();
    ring.accept(&g2).unwrap();
    assert_eq!(ring.granted_gen(st.tag(), 1), Some(2));
    ring.apply_revocation(&revocation).unwrap();
    assert!(ring.holds(NAME, 1), "the key stands on serial 1");
    assert_eq!(ring.granted_gen(st.tag(), 1), None);
    // A re-issue under a certificate that counts, at a lower generation, does not clear it; one at the same or a higher
    // generation does.
    let lower =
        EpochGrant::issue_for_tests(&steward.key, &spec(&st, 1, 30, 1), &public, &k).unwrap();
    ring.accept(&lower).unwrap();
    assert_eq!(ring.granted_gen(st.tag(), 1), None);
    let same =
        EpochGrant::issue_for_tests(&steward.key, &spec(&st, 1, 31, 2), &public, &k).unwrap();
    ring.accept(&same).unwrap();
    assert_eq!(ring.granted_gen(st.tag(), 1), Some(2));

    // Revocation first: the grant under serial 7 is refused and never held, so generation 1 is the answer.
    let mut ring = steward.keyring(DeviceSealKey::from_bytes(SEED));
    ring.add_certificate(other.cert()).unwrap();
    ring.apply_revocation(&revocation).unwrap();
    ring.accept(&g1).unwrap();
    assert_eq!(
        ring.accept(&g2).unwrap_err(),
        D1Error::RevokedCertificate(7)
    );
    assert_eq!(ring.granted_gen(st.tag(), 1), Some(1));
}

#[test]
fn a_generation_taken_away_with_the_only_grant_of_a_slot_still_holds_a_later_lower_one_back() {
    // The slot's only grant (generation 2) rests on serial 7, which is revoked: the slot holds nothing. A grant under serial 1
    // with generation 1 then arrives. It gives the key back, but not a generation the device can write with.
    let steward = Steward::new();
    let mut st = private(&steward);
    let public = DeviceSealKey::from_bytes(SEED).public();
    steward.enrol(&mut st, "device-a", public).unwrap();
    let k = st.epoch_key(&steward.realm);
    let other = certified(&steward.root, &steward.realm_id, 7);
    let g2 = EpochGrant::issue_for_tests(&other, &spec(&st, 1, 20, 2), &public, &k).unwrap();
    let g1 = EpochGrant::issue_for_tests(&steward.key, &spec(&st, 1, 30, 1), &public, &k).unwrap();
    let mut ring = steward.keyring(DeviceSealKey::from_bytes(SEED));
    ring.add_certificate(other.cert()).unwrap();
    ring.accept(&g2).unwrap();
    let effect = ring.apply_revocation(&steward.revocation(7, 8)).unwrap();
    assert_eq!(effect.epochs_dropped, 1);
    assert!(!ring.holds(NAME, 1));
    assert_eq!(ring.latest_epoch_for_tag(st.tag()), None);
    ring.accept(&g1).unwrap();
    assert!(ring.holds(NAME, 1));
    assert_eq!(ring.granted_gen(st.tag(), 1), None);
}

#[test]
fn of_two_grants_at_one_ledger_sequence_under_two_certificates_the_higher_generation_is_the_newer_in_either_order(
) {
    let steward = Steward::new();
    let mut st = private(&steward);
    let public = DeviceSealKey::from_bytes(SEED).public();
    steward.enrol(&mut st, "device-a", public).unwrap();
    let k = st.epoch_key(&steward.realm);
    let other = certified(&steward.root, &steward.realm_id, 2);
    // The higher generation comes under the lower serial in one run and under the higher serial in the other.
    for (low_by, high_by) in [(&steward.key, &other), (&other, &steward.key)] {
        let low = EpochGrant::issue_for_tests(low_by, &spec(&st, 1, 10, 3), &public, &k).unwrap();
        let high = EpochGrant::issue_for_tests(high_by, &spec(&st, 1, 10, 5), &public, &k).unwrap();
        for order in [[&low, &high], [&high, &low]] {
            let mut ring = steward.keyring(DeviceSealKey::from_bytes(SEED));
            ring.add_certificate(other.cert()).unwrap();
            for g in order {
                ring.accept(g).unwrap();
            }
            assert_eq!(ring.granted_gen(st.tag(), 1), Some(5));
        }
    }
}
