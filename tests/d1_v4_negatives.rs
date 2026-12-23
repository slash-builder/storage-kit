//! Negative properties of the D-1 key hierarchy and stored formats.
//!
//! Every adversary here is an [`common::Adversary`]: a device given **everything it legitimately held** (its seal key,
//! writer key, every grant addressed to it, the epoch keys those grants open to, its keyring, and every public artefact
//! it could fetch), and nothing else. Each test tries a block against all of it.
//!
//! The first group states properties of the key hierarchy. The second group states properties of the stored formats
//! (opaque partition tag, anonymous grants, padded blocks, name-free records).

mod common;

use common::{contains, signer, Adversary, Steward};
use storage_kit::d1::*;

/// The signing domain of a CAS record, which the signed bytes start with and the wire form leaves out.
const CTX_RECORD: &[u8] = b"benixos-d1 v4 cas record\0";

fn revoke(
    steward: &Steward,
    st: &mut PartitionState,
    victim: &mut Adversary,
    others: &mut [&mut DeviceKeyring],
) -> RotationGrants {
    let rot = st
        .revoke_device(&steward.realm, &steward.key, 1, &victim.id)
        .unwrap();
    assert_eq!(
        victim.receive(&rot),
        0,
        "a revoked device is granted nothing"
    );
    for ring in others.iter_mut() {
        common::deliver(ring, &rot);
    }
    rot
}

// --------------------------------------------------------------------------- properties that hold today ---------

#[test]
fn a_revoked_device_cannot_open_a_block_sealed_after_the_rotation() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let mut device_a = steward.onboard(&mut st, "device-a");
    let mut device_b = steward.adversary(&mut st, "device-b");
    let pid = st.id();

    let before = device_a.seal(&pid, 1, b"sealed before").unwrap();
    device_b.observe_block(&before);
    // Positive control: the harness really does hand the device its old access.
    assert_eq!(
        device_b.try_open(&before).as_deref(),
        Some(&b"sealed before"[..])
    );

    let rot = revoke(&steward, &mut st, &mut device_b, &mut [&mut device_a]);
    assert_eq!(rot.epoch_id, 2);
    let by_device = device_a.seal(&pid, 2, b"after, by a device").unwrap();
    let by_steward = st.seal(&steward.realm, b"after, by the steward").unwrap();
    for (block, plain) in [
        (&by_device, &b"after, by a device"[..]),
        (&by_steward, &b"after, by the steward"[..]),
    ] {
        device_b.observe_block(block);
        assert_eq!(block.epoch_id, 2);
        // Positive control: the device that was kept reads it.
        assert_eq!(&*device_a.open(block).unwrap(), plain);
        assert_eq!(
            device_b.try_open(block),
            None,
            "opened with something it held"
        );
        assert!(matches!(
            device_b.ring.open(block).unwrap_err(),
            D1Error::KeyMissing(_)
        ));
    }

    // And it stays shut across further rotations.
    for _ in 0..2 {
        let rot = st.rotate(&steward.realm, &steward.key, 1).unwrap();
        assert_eq!(device_b.receive(&rot), 0);
        common::deliver(&mut device_a, &rot);
        let block = st.seal(&steward.realm, b"later").unwrap();
        assert_eq!(device_b.try_open(&block), None);
    }
}

#[test]
fn a_revoked_device_cannot_derive_the_next_epoch_key_from_what_it_holds() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let mut device_a = steward.onboard(&mut st, "device-a");
    let mut device_b = steward.adversary(&mut st, "device-b");
    let pid = st.id();
    let old = device_a.seal(&pid, 1, b"old").unwrap();
    device_b.observe_block(&old);
    let rot = revoke(&steward, &mut st, &mut device_b, &mut [&mut device_a]);
    let k2 = st.epoch_key(&steward.realm);
    device_b.observe_block(&st.seal(&steward.realm, b"new").unwrap());

    // No byte string it holds contains the new key, and no held secret, used as if it were the realm key, derives it.
    for blob in device_b.everything() {
        assert!(!contains(&blob, k2.as_bytes()), "K_epoch(2) is held");
    }
    for secret in device_b.secrets() {
        let guess = derive_epoch_key_for_tag(&KRealm::from_bytes(secret), st.tag(), 2);
        assert_ne!(guess.as_bytes(), k2.as_bytes());
    }
    // Public artefacts about this rotation (grants for the other devices) do not contain it either.
    for g in &rot.grants {
        assert!(!contains(&g.to_canonical_bytes(), k2.as_bytes()));
    }
    // The realm key itself is not among the things held.
    for blob in device_b.everything() {
        assert!(!contains(&blob, steward.realm.as_bytes()));
    }
}

#[test]
fn a_device_of_one_person_cannot_open_another_persons_blocks() {
    let steward = Steward::new();
    let (mut person_a, mut kid) = (steward.private("person-a"), steward.private("kid"));
    let kid_phone = steward.adversary(&mut kid, "kid-phone");
    let person_a_phone = steward.onboard(&mut person_a, "person-a-phone");
    let block = person_a_phone
        .seal(&person_a.id(), 1, b"person:person-a private")
        .unwrap();
    assert_eq!(kid_phone.try_open(&block), None);
    // The kid's device opens the kid's own data (positive control).
    let own = kid.seal(&steward.realm, b"kid's own").unwrap();
    assert_eq!(kid_phone.try_open(&own).as_deref(), Some(&b"kid's own"[..]));
}

#[test]
fn nothing_a_device_holds_derives_a_tag_or_a_tag_keyed_epoch_key() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let mut device_a = steward.onboard(&mut st, "device-a");
    let mut device_b = steward.adversary(&mut st, "device-b");
    let kind = st.kind().clone();
    let tag = derive_partition_tag(&steward.realm, &kind).unwrap();
    assert_eq!(&tag, st.tag());
    let k1 = derive_epoch_key_for_tag(&steward.realm, &tag, 1);
    let k2 = derive_epoch_key_for_tag(&steward.realm, &tag, 2);
    revoke(&steward, &mut st, &mut device_b, &mut [&mut device_a]);

    // The device holds the tag-keyed key for epoch 1 as well, and sees the tag (it is a storage location).
    let mut held = device_b.secrets();
    held.push(*k1.as_bytes());
    device_b.observe(tag.as_bytes().to_vec());
    for blob in device_b.everything() {
        assert!(!contains(&blob, k2.as_bytes()), "K_epoch(tag, 2) is held");
        assert!(!contains(&blob, steward.realm.as_bytes()));
    }
    // Used as a realm key, none of it derives the real tag, the real epoch-2 key, or a usable tag-keyed key.
    for secret in held {
        let as_realm = KRealm::from_bytes(secret);
        assert_ne!(derive_partition_tag(&as_realm, &kind).unwrap(), tag);
        assert_ne!(
            derive_epoch_key_for_tag(&as_realm, &tag, 2).as_bytes(),
            k2.as_bytes()
        );
    }
}

// ------------------------------------------------------------------------------- v4 properties (not yet) ---------

/// A partition, a device, one sealed secret and the CAS record that makes it a value, plus the partition, device,
/// secret and writer names to look for.
struct Fixture {
    steward: Steward,
    st: PartitionState,
    ring: DeviceKeyring,
    block: D1Block,
    record: CasUpdate,
}

fn fixture() -> Fixture {
    let steward = Steward::new();
    let mut st = steward.private("alice-wonderland");
    let ring = steward.onboard(&mut st, "laptop-of-alice");
    let writer = signer();
    let block = ring.seal(&st.id(), 1, b"1234").unwrap();
    let record = common::hand_signed_record(
        &writer,
        st.tag(),
        random_bytes32().unwrap()[..16].try_into().unwrap(),
        1,
        1,
        1,
        &[],
        block.content_hash(),
    );
    Fixture {
        steward,
        st,
        ring,
        block,
        record,
    }
}

#[test]
fn a_stored_block_names_neither_the_partition_nor_a_device() {
    let f = fixture();
    let bytes = f.block.to_canonical_bytes();
    // Positive control: the scan finds what is there.
    assert!(contains(&bytes, f.st.tag().as_bytes()));
    assert!(!contains(&bytes, f.st.id().as_bytes()));
    assert!(!contains(&bytes, b"alice-wonderland"));
    assert!(!contains(&bytes, b"laptop-of-alice"));
}

#[test]
fn a_stored_grant_names_neither_the_partition_nor_its_device() {
    let f = fixture();
    let g =
        f.st.grant_epoch(&f.steward.realm, &f.steward.key, 1, "laptop-of-alice", 1)
            .unwrap();
    let bytes = g.to_canonical_bytes();
    // Positive control: the scan finds the tag, which a grant does carry.
    assert!(contains(&bytes, f.st.tag().as_bytes()));
    assert!(!contains(&bytes, f.st.id().as_bytes()));
    assert!(!contains(&bytes, b"alice-wonderland"));
    assert!(!contains(&bytes, b"laptop-of-alice"));
    assert!(!contains(&bytes, b"person:"));
    // The device it is addressed to learns the name from inside it (the fixture's keyring accepted this very grant).
    assert_eq!(f.ring.tag_of(&f.st.id()), Some(*f.st.tag()));
}

#[test]
fn a_stored_record_names_neither_the_secret_nor_its_writer() {
    let f = fixture();
    let mut bytes = f.record.signing_bytes();
    bytes.extend_from_slice(&f.record.signature);
    assert_eq!(bytes, [CTX_RECORD, &f.record.to_bytes()[..]].concat());
    // Positive control: the scan finds what is there (the partition's opaque tag), and the wire form holds the same.
    assert!(contains(&bytes, f.st.tag().as_bytes()));
    assert!(contains(&f.record.to_bytes(), f.st.tag().as_bytes()));
    for stored in [&bytes, &f.record.to_bytes()] {
        assert!(!contains(stored, b"bank-pin"));
        assert!(!contains(stored, b"alice-writer"));
        assert!(!contains(stored, b"alice-wonderland"));
        assert!(!contains(stored, f.st.id().as_bytes()));
    }
}

#[test]
fn a_stored_block_does_not_reveal_the_exact_plaintext_length() {
    let f = fixture();
    let pid = f.st.id();
    let short = f.ring.seal(&pid, 1, b"x").unwrap();
    let longer = f.ring.seal(&pid, 1, &[7u8; 200]).unwrap();
    assert_eq!(
        short.to_canonical_bytes().len(),
        longer.to_canonical_bytes().len()
    );
    let big = f.ring.seal(&pid, 1, &[7u8; 5000]).unwrap();
    assert!(big.to_canonical_bytes().len() > short.to_canonical_bytes().len());
}
