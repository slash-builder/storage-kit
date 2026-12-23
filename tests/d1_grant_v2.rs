//! Epoch grants (format 2): who may sign them, who can open them, and what they carry.
//!
//! Needs the `test-support` feature: it builds grants by hand (`EpochGrant::issue_for_tests`), as no public constructor can.
#![cfg(feature = "test-support")]

mod common;

use common::{certified, contains, signer, state, Steward, LEDGER};
use storage_kit::d1::*;

/// One enrolled device of `st` that has been granted nothing yet, and the keyring that will hold what it is granted.
fn enrolled(steward: &Steward, st: &mut PartitionState, id: &str) -> DeviceKeyring {
    let ring = steward.keyring(DeviceSealKey::generate().unwrap());
    steward.enrol(st, id, ring.public()).unwrap();
    ring
}

fn grant_for(steward: &Steward, st: &PartitionState, device: &str) -> EpochGrant {
    st.grant_epoch(&steward.realm, &steward.key, LEDGER, device, 1)
        .unwrap()
}

#[test]
fn a_grant_signed_by_an_uncertified_steward_is_refused_and_one_naming_a_certificate_not_held_waits()
{
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let mut ring = enrolled(&steward, &mut st, "device-a");
    let public = ring.public();
    let spec = |epoch_id| GrantSpec {
        tag: *st.tag(),
        partition: "person:person-a/private",
        epoch_id,
        ledger_seq: LEDGER,
        gen: 0,
    };
    let k = st.epoch_key(&steward.realm);
    let issue = |signer: &StewardSigner| {
        EpochGrant::issue_for_tests(signer, &spec(1), &public, &k).unwrap()
    };

    let refusals: Vec<(&str, StewardSigner)> = vec![
        // Certified by a root that is not the pinned one (it names serial 1, which the ring holds for the real steward,
        // so the signature is what refuses it).
        ("another root", certified(&signer(), &steward.realm_id, 1)),
        // The steward key certifying itself (its own key as the "root").
        ("self-certified", {
            let key = signer();
            let seal = DeviceSealKey::generate().unwrap().public();
            let cert = StewardCert::issue(
                &key,
                &key.verifying_key().to_bytes(),
                1,
                &key.verifying_key(),
                &seal,
            )
            .unwrap();
            StewardSigner::new(key, cert).unwrap()
        }),
    ];
    for (what, s) in refusals {
        let g = issue(&s);
        assert!(g.verify(&steward.certs()).is_err(), "{what}");
        assert!(ring.accept(&g).is_err(), "{what}");
        assert!(ring.add_certificate(s.cert()).is_err(), "{what}");
        assert!(!ring.holds("person:person-a/private", 1), "{what}");
        assert_eq!(ring.tag_of("person:person-a/private"), None, "{what}");
    }

    // A steward the root did certify, whose certificate this device has not been given yet: the grant cannot be checked,
    // so it waits (nothing is kept, nothing is an error) and is taken once the certificate arrives.
    let later = certified(&steward.root, &steward.realm_id, 9);
    let g = issue(&later);
    assert_eq!(
        g.verify(&steward.certs()).unwrap_err(),
        D1Error::UnknownCertificate(9)
    );
    assert_eq!(ring.accept(&g).unwrap(), GrantOutcome::AwaitingCertificate);
    assert!(!ring.holds("person:person-a/private", 1));
    assert_eq!(ring.tag_of("person:person-a/private"), None);
    assert_eq!(
        ring.accept_all(std::slice::from_ref(&g)).unwrap(),
        GrantReport {
            awaiting_certificate: 1,
            ..GrantReport::default()
        }
    );
    assert_eq!(ring.add_certificate(later.cert()).unwrap(), CertAdded::New);
    assert_eq!(ring.accept(&g).unwrap(), GrantOutcome::Accepted);
    assert!(ring.holds("person:person-a/private", 1));
}

#[test]
fn a_grant_cannot_borrow_another_stewards_certificate_or_signature() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let mut ring = enrolled(&steward, &mut st, "device-a");
    let g = grant_for(&steward, &st, "device-a");
    assert_eq!(g.cert_serial, 1);

    // A second steward of the same realm, whose certificate the device holds too.
    let other = steward.sibling();
    assert_eq!(other.key.cert().cert_serial, 2);
    ring.add_certificate(other.key.cert()).unwrap();
    let mut both = steward.certs();
    both.add_certificate(other.key.cert()).unwrap();

    // The first steward's grant naming the second steward's certificate, and the second steward's naming the first's.
    let mut under_other = g.clone();
    under_other.cert_serial = 2;
    let mut by_other = EpochGrant::issue_for_tests(
        &other.key,
        &GrantSpec {
            tag: *st.tag(),
            partition: "person:person-a/private",
            epoch_id: 1,
            ledger_seq: LEDGER,
            gen: 0,
        },
        &ring.public(),
        &st.epoch_key(&steward.realm),
    )
    .unwrap();
    assert_eq!(by_other.cert_serial, 2);
    by_other.verify(&both).unwrap();
    by_other.cert_serial = 1;

    // The same steward key under a second certificate the root issued: the signature covers the serial, so a grant cannot
    // be relabelled to a certificate its signer did not sign it under.
    let seal = DeviceSealKey::generate().unwrap().public();
    let recertified = StewardCert::issue(
        &steward.root,
        &steward.realm_id,
        3,
        &steward.key.verifying_key(),
        &seal,
    )
    .unwrap();
    ring.add_certificate(&recertified).unwrap();
    both.add_certificate(&recertified).unwrap();
    let mut relabelled = g.clone();
    relabelled.cert_serial = 3;

    for t in [&under_other, &by_other, &relabelled] {
        assert_eq!(t.verify(&both).unwrap_err(), D1Error::BadSignature);
        assert_eq!(ring.accept(t).unwrap_err(), D1Error::BadSignature);
        assert!(!ring.holds("person:person-a/private", 1));
    }
    assert_eq!(ring.accept(&g).unwrap(), GrantOutcome::Accepted);
}

#[test]
fn a_wrong_device_realm_tag_or_epoch_grant_never_opens() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let mut device_a = enrolled(&steward, &mut st, "device-a");
    let mut device_b = enrolled(&steward, &mut st, "device-b");
    let g = grant_for(&steward, &st, "device-a");

    // Wrong device: authentic, not its own, and nothing is kept.
    assert_eq!(device_b.accept(&g).unwrap(), GrantOutcome::NotForThisDevice);
    assert!(!device_b.holds(&st.id(), 1));
    assert_eq!(device_b.tag_of(&st.id()), None);

    // Wrong realm: the same grant against a device that pinned another root is not authentic at all.
    let foreign = Steward::new();
    let mut stranger = foreign.keyring(DeviceSealKey::generate().unwrap());
    assert!(stranger.accept(&g).is_err());
    // And a grant from another realm's steward is refused by this device, even though it is addressed to it.
    let mut foreign_st = foreign.private("person-a");
    foreign
        .enrol(&mut foreign_st, "device-a", device_a.public())
        .unwrap();
    let foreign_grant = grant_for(&foreign, &foreign_st, "device-a");
    assert!(device_a.accept(&foreign_grant).is_err());
    assert!(!device_a.holds(&st.id(), 1));

    // Wrong tag or epoch: a grant is for exactly one (tag, epoch); relabelling it breaks the signature.
    for relabel in [
        Box::new(|t: &mut EpochGrant| t.tag = PartitionTag::from_bytes([9; 16]))
            as Box<dyn Fn(&mut EpochGrant)>,
        Box::new(|t: &mut EpochGrant| t.epoch_id = 2),
        Box::new(|t: &mut EpochGrant| t.ledger_seq += 1),
    ] {
        let mut t = g.clone();
        relabel(&mut t);
        assert_eq!(device_a.accept(&t).unwrap_err(), D1Error::BadSignature);
        assert!(!device_a.holds(&st.id(), 1));
    }
    assert_eq!(device_a.accept(&g).unwrap(), GrantOutcome::Accepted);
}

#[test]
fn a_device_tries_the_grants_of_an_epoch_and_keeps_only_its_own() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let mut rings: Vec<DeviceKeyring> = (0..6)
        .map(|i| enrolled(&steward, &mut st, &format!("device-{i}")))
        .collect();
    let rot = st.rotate(&steward.realm, &steward.key, LEDGER).unwrap();
    assert_eq!(rot.grants.len(), 6);
    for ring in &mut rings {
        let report = ring.accept_all(&rot.grants).unwrap();
        assert_eq!(
            report,
            GrantReport {
                accepted: 1,
                not_for_this_device: 5,
                refused: vec![],
                ..GrantReport::default()
            }
        );
        assert!(ring.holds(&st.id(), 2));
        assert_eq!(ring.latest_epoch(&st.id()), Some(2));
    }
    // Replaying the batch changes nothing.
    let report = rings[0].accept_all(&rot.grants).unwrap();
    assert_eq!((report.accepted, report.not_for_this_device), (1, 5));
    assert!(report.refused.is_empty());

    // A refused grant in the batch does not stop the others, and is reported.
    let mut fresh = steward.keyring(DeviceSealKey::generate().unwrap());
    steward.enrol(&mut st, "fresh", fresh.public()).unwrap();
    let rot2 = st.rotate(&steward.realm, &steward.key, LEDGER).unwrap();
    let mut tampered = rot.grants[0].clone();
    tampered.signature[0] ^= 1;
    let mut batch = vec![tampered];
    batch.extend(rot2.grants.iter().cloned());
    let report = fresh.accept_all(&batch).unwrap();
    assert_eq!(report.accepted, 1);
    assert_eq!(report.not_for_this_device, rot2.grants.len() - 1);
    assert_eq!(report.refused, vec![D1Error::BadSignature]);
}

#[test]
fn a_full_roster_of_grants_is_tried_and_one_extra_object_changes_nothing() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let mut me = enrolled(&steward, &mut st, "me");
    let mut grants = vec![grant_for(&steward, &st, "me")];
    // 63 other devices, each with its own grant (a real roster is capped at 64 too).
    for i in 0..63 {
        let id = format!("other-{i}");
        let _ring = enrolled(&steward, &mut st, &id);
        grants.push(grant_for(&steward, &st, &id));
    }
    assert_eq!(grants.len(), 64);
    let report = me.accept_all(&grants).unwrap();
    assert_eq!((report.accepted, report.not_for_this_device), (1, 63));
    assert!(report.refused.is_empty());
    // One more object in the batch (a copy of a grant, or one with a bad signature) does not refuse the batch: the grants
    // that are authentic are all still tried.
    let mut tampered = grants[1].clone();
    tampered.signature[0] ^= 1;
    // A device that is not on the roster tries all 64 real grants whichever extra object comes first.
    for (extra, refused, duplicates) in [(grants[0].clone(), 0, 1), (tampered, 1, 0)] {
        let mut outsider = steward.keyring(DeviceSealKey::generate().unwrap());
        let mut batch = grants.clone();
        batch.insert(0, extra);
        let report = outsider.accept_all(&batch).unwrap();
        assert_eq!(report.not_for_this_device, 64, "{report:?}");
        assert_eq!(
            (report.refused.len(), report.duplicates),
            (refused, duplicates)
        );
        assert_eq!(report.not_considered, 0);
    }
    // And the roster itself stops at 64, so a rotation never emits more.
    assert!(matches!(
        steward.enrol(
            &mut st,
            "one-too-many",
            DeviceSealKey::generate().unwrap().public()
        ),
        Err(D1Error::TooManyDevices(64))
    ));
}

#[test]
fn a_batch_of_more_than_the_candidate_bound_is_refused_with_its_own_error() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let mut me = enrolled(&steward, &mut st, "me");
    let own = grant_for(&steward, &st, "me");
    let mut tampered = own.clone();
    tampered.signature[0] ^= 1;
    let mut batch = vec![own.clone()];
    batch.extend(std::iter::repeat_n(tampered, MAX_CANDIDATE_GRANTS));
    assert_eq!(
        me.accept_all(&batch).unwrap_err(),
        D1Error::TooManyCandidateGrants(256)
    );
    assert!(!me.holds(&st.id(), 1), "nothing in the batch was tried");
    assert_ne!(
        D1Error::TooManyCandidateGrants(256),
        D1Error::TooManyDevices(256)
    );
    // One fewer and the batch is looked at: the tampered copies are one grant, refused once, and the real one is kept.
    batch.pop();
    let report = me.accept_all(&batch).unwrap();
    assert_eq!(report.accepted, 1);
    assert!(me.holds(&st.id(), 1));
}

#[test]
fn a_grant_carries_the_name_and_generation_sealed_and_the_ledger_sequence_in_the_clear() {
    let steward = Steward::new();
    let mut st = steward.private("alice-wonderland");
    let mut ring = enrolled(&steward, &mut st, "laptop-of-alice");
    assert_eq!(st.writer_gen("laptop-of-alice"), Some(0));
    for want in 1..=3u32 {
        assert_eq!(steward.bump(&mut st, "laptop-of-alice").unwrap(), want);
    }
    let ledger_seq = 0x0102_0304_0506_0708u64;
    let g = st
        .grant_epoch(
            &steward.realm,
            &steward.key,
            ledger_seq,
            "laptop-of-alice",
            1,
        )
        .unwrap();
    let bytes = g.to_canonical_bytes();
    assert_eq!(g.ledger_seq, ledger_seq);
    assert!(
        contains(&bytes, &ledger_seq.to_be_bytes()),
        "ledger_seq is public"
    );
    assert!(!contains(&bytes, b"alice-wonderland"));
    assert!(!contains(&bytes, b"laptop-of-alice"));
    assert!(!contains(&bytes, b"person:"));
    assert!(!contains(&bytes, st.id().as_bytes()));
    assert!(contains(&bytes, st.tag().as_bytes()));

    // Only the addressed device learns the name, the generation and the key.
    assert_eq!(ring.accept(&g).unwrap(), GrantOutcome::Accepted);
    assert_eq!(
        ring.tag_of("person:alice-wonderland/private"),
        Some(*st.tag())
    );
    assert_eq!(ring.granted_gen(st.tag(), 1), Some(3));
    assert_eq!(ring.granted_gen(st.tag(), 2), None);
    assert_eq!(
        ring.granted_gen(&PartitionTag::from_bytes([0; 16]), 1),
        None
    );
}

#[test]
fn a_grant_for_the_shortest_and_the_longest_partition_id_has_the_same_length() {
    // The sealed part hides the length of the partition's name: whatever the name, the sealed part and the whole grant
    // are the same length, so a custodian that sees a grant learns nothing about the name from its size.
    let steward = Steward::new();
    let longest_person = "p".repeat(64);
    let longest_shared = "h".repeat(64);
    let mut lengths = std::collections::BTreeSet::new();
    for kind in [
        PartitionKind::household_shared("a").unwrap(),
        PartitionKind::person_private("a").unwrap(),
        PartitionKind::person_private(&longest_person).unwrap(),
        PartitionKind::household_shared(&longest_shared).unwrap(),
        PartitionKind::HouseholdStewardship,
    ] {
        let mut st = state(&steward.realm, kind);
        let mut ring = enrolled(&steward, &mut st, "device-a");
        let g = grant_for(&steward, &st, "device-a");
        lengths.insert((g.sealed.len(), g.to_canonical_bytes().len()));
        // And each one still opens to its own name.
        assert_eq!(ring.accept(&g).unwrap(), GrantOutcome::Accepted);
        assert_eq!(ring.tag_of(&st.id()), Some(*st.tag()));
    }
    assert_eq!(lengths.len(), 1, "{lengths:?}");
    assert_eq!(lengths.into_iter().next(), Some((184, 341)));
}

#[test]
fn the_writer_generation_follows_the_device_through_rotation_and_re_enrolment() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let mut a = enrolled(&steward, &mut st, "a");
    let mut b = enrolled(&steward, &mut st, "b");
    assert_eq!(steward.bump(&mut st, "a").unwrap(), 1);
    assert_eq!(st.writer_gen("b"), Some(0));
    assert_eq!(st.writer_gen("nobody"), None);
    assert_eq!(
        steward.bump(&mut st, "nobody").unwrap_err(),
        D1Error::KeyMissing("nobody".into())
    );

    let rot = st.rotate(&steward.realm, &steward.key, 5).unwrap();
    assert!(rot.grants.iter().all(|g| g.ledger_seq == 5));
    a.accept_all(&rot.grants).unwrap();
    b.accept_all(&rot.grants).unwrap();
    assert_eq!(a.granted_gen(st.tag(), 2), Some(1));
    assert_eq!(b.granted_gen(st.tag(), 2), Some(0));

    // Re-enrolling is a new roster entry under a new seal key: it starts again at generation 0.
    let fresh_key = DeviceSealKey::generate().unwrap();
    steward.re_enrol(&mut st, "a", fresh_key.public()).unwrap();
    assert_eq!(st.writer_gen("a"), Some(0));
    // A revoked device is gone from the roster, and with it its generation.
    let rot = st
        .revoke_device(&steward.realm, &steward.key, 6, "b")
        .unwrap();
    assert!(rot.grants.iter().all(|g| g.ledger_seq == 6));
    assert_eq!(st.writer_gen("b"), None);
}

#[test]
fn a_replayed_grant_changes_nothing_and_a_conflicting_one_puts_the_epoch_in_dispute() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let seed = *DeviceSealKey::generate().unwrap().to_bytes();
    let new_ring = || steward.keyring(DeviceSealKey::from_bytes(seed));
    let mut ring = new_ring();
    steward.enrol(&mut st, "device-a", ring.public()).unwrap();
    let public = ring.public();
    let id = st.id();
    let k = st.epoch_key(&steward.realm);
    let spec = |ledger_seq, gen| GrantSpec {
        tag: *st.tag(),
        partition: "person:person-a/private",
        epoch_id: 1,
        ledger_seq,
        gen,
    };
    let issue = |spec: &GrantSpec<'_>, key: &KEpoch| {
        EpochGrant::issue_for_tests(&steward.key, spec, &public, key).unwrap()
    };
    let g10 = issue(&spec(10, 1), &k);
    assert_eq!(ring.accept(&g10).unwrap(), GrantOutcome::Accepted);
    assert_eq!(ring.granted_gen(st.tag(), 1), Some(1));

    // The same grant again, and an older one (lower ledger sequence, another generation): nothing moves.
    assert_eq!(ring.accept(&g10).unwrap(), GrantOutcome::Accepted);
    let older = issue(&spec(9, 7), &k);
    assert_eq!(ring.accept(&older).unwrap(), GrantOutcome::Accepted);
    assert_eq!(ring.granted_gen(st.tag(), 1), Some(1));
    // A newer one carries the newer generation, with the same key.
    let newer = issue(&spec(11, 2), &k);
    assert_eq!(ring.accept(&newer).unwrap(), GrantOutcome::Accepted);
    assert_eq!(ring.granted_gen(st.tag(), 1), Some(2));

    // At the same ledger sequence the higher generation is the newer one, whichever arrived first.
    let tie = issue(&spec(11, 9), &k);
    assert_eq!(ring.accept(&tie).unwrap(), GrantOutcome::Accepted);
    assert_eq!(ring.granted_gen(st.tag(), 1), Some(9));
    let mut other_order = new_ring();
    assert_eq!(other_order.accept(&tie).unwrap(), GrantOutcome::Accepted);
    assert_eq!(other_order.accept(&newer).unwrap(), GrantOutcome::Accepted);
    assert_eq!(other_order.granted_gen(st.tag(), 1), Some(9));

    // A different key for an epoch already held, from a valid steward at a later sequence, is an error, and the epoch is
    // then in dispute: both keys are held and neither counts. The write floor does not move down, and a block of the epoch
    // cannot be opened until all but one of the two stop counting.
    let other_key = KEpoch::from_bytes([0x42; 32]);
    let conflicting = issue(&spec(12, 2), &other_key);
    assert!(matches!(
        ring.accept(&conflicting).unwrap_err(),
        D1Error::InvalidGrant(m) if m.contains("change an epoch key")
    ));
    let block = st.seal(&steward.realm, b"the first key").unwrap();
    assert!(matches!(ring.open(&block), Err(D1Error::KeyMissing(_))));
    assert!(!ring.holds(&id, 1));
    assert_eq!(ring.granted_gen(st.tag(), 1), None);
    assert_eq!(ring.latest_epoch_for_tag(st.tag()), Some(1));
    assert!(matches!(
        ring.seal_for_tag(st.tag(), 1, b"x"),
        Err(D1Error::KeyMissing(_))
    ));
    // The same disputed pair in the other order is in the same state, and offering either again changes nothing.
    let mut reversed = new_ring();
    assert_eq!(
        reversed.accept(&conflicting).unwrap(),
        GrantOutcome::Accepted
    );
    assert!(reversed.accept(&g10).is_err());
    assert!(!reversed.holds(&id, 1));
    assert!(ring.accept(&conflicting).is_err() && ring.accept(&g10).is_err());
    assert!(!ring.holds(&id, 1));
}

#[test]
fn a_clash_is_reported_for_the_grant_that_was_offered_and_not_for_another_grant_of_its_slot() {
    let steward = Steward::new();
    let st = steward.private("person-a");
    let other = steward.private("kid");
    let ring_key = DeviceSealKey::generate().unwrap();
    let mut ring = steward.keyring(DeviceSealKey::from_bytes(*ring_key.to_bytes()));
    let public = ring.public();
    let k = st.epoch_key(&steward.realm);
    let grant = |tag, partition| {
        let spec = GrantSpec {
            tag,
            partition,
            epoch_id: 1,
            ledger_seq: 10,
            gen: 0,
        };
        EpochGrant::issue_for_tests(&steward.key, &spec, &public, &k).unwrap()
    };
    // One name under two tags: the name is bound to both, and the first slot now holds a grant in a name clash.
    let a = grant(*st.tag(), "person:person-a/private");
    let b = grant(*other.tag(), "person:person-a/private");
    // A second name in the first slot's tag: the clash of this grant is about the tag, not the name.
    let c = grant(*st.tag(), "household/media");
    assert_eq!(ring.accept(&a).unwrap(), GrantOutcome::Accepted);
    assert!(matches!(
        ring.accept(&b).unwrap_err(),
        D1Error::InvalidGrant(m) if m.contains("partition is already bound to another tag")
    ));
    assert!(matches!(
        ring.accept(&c).unwrap_err(),
        D1Error::InvalidGrant(m) if m.contains("tag is already bound to another partition")
    ));
}

#[test]
fn a_tag_named_differently_is_a_clash_in_either_order_and_neither_name_counts_while_it_lasts() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let seed = *DeviceSealKey::generate().unwrap().to_bytes();
    let new_ring = || steward.keyring(DeviceSealKey::from_bytes(seed));
    let public = new_ring().public();
    steward.enrol(&mut st, "device-a", public).unwrap();
    let k = st.epoch_key(&steward.realm);
    let spec = |partition, epoch_id, ledger_seq| GrantSpec {
        tag: *st.tag(),
        partition,
        epoch_id,
        ledger_seq,
        gen: 0,
    };
    let first = EpochGrant::issue_for_tests(
        &steward.key,
        &spec("person:person-a/private", 1, 10),
        &public,
        &k,
    )
    .unwrap();
    let second =
        EpochGrant::issue_for_tests(&steward.key, &spec("household/media", 2, 13), &public, &k)
            .unwrap();
    for order in [[&first, &second], [&second, &first]] {
        let mut ring = new_ring();
        assert_eq!(ring.accept(order[0]).unwrap(), GrantOutcome::Accepted);
        assert!(matches!(
            ring.accept(order[1]).unwrap_err(),
            D1Error::InvalidGrant(m) if m.contains("tag is already bound")
        ));
        assert_eq!(ring.tag_of("person:person-a/private"), None);
        assert_eq!(ring.tag_of("household/media"), None);
        // The floor still names the tag's newest epoch.
        assert_eq!(ring.latest_epoch_for_tag(st.tag()), Some(2));
    }
}

#[test]
fn other_grant_formats_are_refused() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let _ring = enrolled(&steward, &mut st, "device-a");
    let g = grant_for(&steward, &st, "device-a");
    let bytes = g.to_canonical_bytes();
    assert!(EpochGrant::from_canonical_bytes(&bytes).is_ok());
    let magic = b"benixos-d1-grant-v2\0";
    assert!(bytes.starts_with(magic));
    for old in *b"01" {
        let mut v = bytes.clone();
        v[magic.len() - 2] = old;
        assert!(EpochGrant::from_canonical_bytes(&v).is_err());
    }
    // A layout with the partition and device named in clear, a bare signature and no certificate.
    let mut v1 = b"benixos-d1-grant-v1\0".to_vec();
    v1.push(1);
    v1.extend_from_slice(&(17u32).to_be_bytes());
    v1.extend_from_slice(b"person:person-a/private");
    v1.extend_from_slice(&1u64.to_be_bytes());
    v1.extend_from_slice(&(6u32).to_be_bytes());
    v1.extend_from_slice(b"device-a!");
    v1.extend_from_slice(&[7u8; 32]);
    v1.extend_from_slice(&(48u32).to_be_bytes());
    v1.extend_from_slice(&[8u8; 48]);
    v1.extend_from_slice(&[9u8; 64]);
    assert!(EpochGrant::from_canonical_bytes(&v1).is_err());
}

#[test]
fn a_keyring_pins_a_usable_realm_root() {
    assert!(matches!(
        RealmRoot::from_bytes(&[0u8; 32], [5; 32]),
        Err(D1Error::InvalidKey(_))
    ));
    let steward = Steward::new();
    let ring = steward.keyring(DeviceSealKey::generate().unwrap());
    assert_eq!(ring.realm_root(), &steward.vk());
    assert_eq!(steward.vk().realm_id(), steward.realm_id);
    assert_ne!(
        steward.vk().realm_id(),
        steward.root.verifying_key().to_bytes()
    );
    assert!(format!("{ring:?}").contains("DeviceKeyring"));
    let mut st = steward.private("person-a");
    let g = {
        steward.enrol(&mut st, "device-a", ring.public()).unwrap();
        grant_for(&steward, &st, "device-a")
    };
    let opened = g.open(&steward.certs(), &DeviceSealKey::generate().unwrap());
    assert!(opened.unwrap().is_none());
}
