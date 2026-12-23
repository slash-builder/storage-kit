//! The realm id is chosen independently of the realm root key. A realm re-keyed under a new id, even one that keeps the
//! same root key, shares no valid certificate, revocation, grant, attestation, registration or writer key with the realm
//! it replaces.

mod common;

use common::{new_realm_id, Steward, LEDGER};
use storage_kit::d1::*;

#[test]
fn a_realm_id_is_not_the_root_key_and_is_not_empty() {
    let steward = Steward::new();
    let root = steward.root.verifying_key();
    let root_bytes = root.to_bytes();
    // The root key itself, or nothing, is refused as an id (and a bad root is refused whatever the id).
    for bad in [root_bytes, [0u8; 32]] {
        assert!(matches!(
            RealmRoot::new(&root, bad),
            Err(D1Error::InvalidKey(_))
        ));
        assert!(matches!(
            RealmRoot::from_bytes(&root_bytes, bad),
            Err(D1Error::InvalidKey(_))
        ));
    }
    assert!(matches!(
        RealmRoot::from_bytes(&[0u8; 32], [7; 32]),
        Err(D1Error::InvalidKey(_))
    ));
    // Anything else is a usable id, and it is the id the root reports.
    let anchored = RealmRoot::new(&root, [7; 32]).unwrap();
    assert_eq!(anchored.realm_id(), [7; 32]);
    assert_eq!(anchored.verifying_key(), &root);
    // Two pins of one root under different ids are different pins.
    assert_ne!(anchored, RealmRoot::new(&root, [8; 32]).unwrap());
    // Generated ids are random, never zero, and never a key.
    let ids: Vec<[u8; 32]> = (0..16).map(|_| new_realm_id()).collect();
    for (i, a) in ids.iter().enumerate() {
        assert_ne!(*a, [0u8; 32]);
        assert_ne!(*a, root_bytes);
        assert!(ids[i + 1..].iter().all(|b| a != b));
    }
}

#[test]
fn a_certificate_issued_under_one_id_is_refused_under_another_though_the_root_is_the_same() {
    let old = Steward::new();
    let new = old.rekeyed();
    assert_eq!(old.root.to_bytes(), new.root.to_bytes());
    assert_ne!(old.realm_id, new.realm_id);

    let mut ring = new.keyring(DeviceSealKey::generate().unwrap());
    // The old steward's certificate carries the old id: the root's signature is genuine and it is refused all the same.
    assert!(old.key.cert().verify(&old.vk()).is_ok());
    let err = ring.add_certificate(old.key.cert()).unwrap_err();
    assert!(
        matches!(&err, D1Error::InvalidGrant(m) if m.contains("another realm")),
        "{err:?}"
    );
    // A grant from the old steward therefore cannot be checked: its certificate never gets in.
    let mut st = old.private("person-a");
    old.enrol(&mut st, "device-a", ring.public()).unwrap();
    let g = st
        .grant_epoch(&old.realm, &old.key, LEDGER, "device-a", 1)
        .unwrap();
    // Same serial (1) as the new steward's certificate, a different key: the signature does not verify.
    assert_eq!(ring.accept(&g).unwrap_err(), D1Error::BadSignature);
    assert!(!ring.holds(&st.id(), 1));
    // A revocation the root signed under the old id is no revocation here.
    assert!(ring.apply_revocation(&old.revocation(1, 2)).is_err());
    assert!(!ring.certificates().is_revoked(1));
}

#[test]
fn an_attestation_or_registration_made_for_one_id_is_refused_under_another() {
    let old = Steward::new();
    old.identity_of("device-a");
    let new = old.rekeyed();
    // Each realm lists the device under the same identity key (the roster is the same people and devices).
    let mut st_old = old.private("person-a");
    let mut st_new = new.private("person-a");
    let secrets = DeviceSecrets::generate().unwrap();
    old.enrol(&mut st_old, "device-a", secrets.seal_key().public())
        .unwrap();

    // The attestation the device made for the old realm does not enrol it in the new one: the challenge number matches
    // (both realms start at 1), the identity is listed, the key is fine; only the realm id differs (the attestation names the new partition's tag, so the tag is not what refuses it).
    let challenge = new.challenge(&mut st_new, "device-a").unwrap();
    let for_old = old
        .attest(
            st_new.tag(),
            "device-a",
            challenge,
            &secrets.seal_key().public(),
        )
        .unwrap();
    assert_eq!(
        st_new
            .enroll(
                &new.key,
                &new.roster(),
                "device-a",
                &challenge,
                secrets.seal_key().public(),
                &for_old
            )
            .unwrap_err(),
        D1Error::BadSignature
    );
    assert!(!st_new.is_enrolled("device-a"));
    // One made for the new realm does.
    new.enrol(&mut st_new, "device-a", secrets.seal_key().public())
        .unwrap();

    // The registration made for the old realm names the old id: it does not verify in the new one, and the writer key
    // the device derives for the new realm is another key (the id is an input of the derivation).
    let key_old = derive_writer_key(secrets.device_root(), &old.realm_id, st_old.tag(), 0);
    let reg_old = WriterKeyRegistration::create(
        &old.identity_of("device-a"),
        &key_old,
        &old.realm_id,
        st_old.tag(),
        0,
        &secrets.seal_key().public(),
    )
    .unwrap();
    st_old
        .verify_registration(&old.key, &old.roster(), "device-a", &reg_old)
        .unwrap();
    let err = st_new
        .verify_registration(&new.key, &new.roster(), "device-a", &reg_old)
        .unwrap_err();
    assert!(matches!(err, D1Error::InvalidPartition(_)), "{err:?}");
    // Even for the same tag (a registration crafted for the new tag but the old id) the id is checked.
    let key_same_tag = derive_writer_key(secrets.device_root(), &old.realm_id, st_new.tag(), 0);
    let crafted = WriterKeyRegistration::create(
        &new.identity_of("device-a"),
        &key_same_tag,
        &old.realm_id,
        st_new.tag(),
        0,
        &secrets.seal_key().public(),
    )
    .unwrap();
    assert!(matches!(
        st_new
            .verify_registration(&new.key, &new.roster(), "device-a", &crafted)
            .unwrap_err(),
        D1Error::InvalidGrant(m) if m.contains("another realm")
    ));
    let key_new = derive_writer_key(secrets.device_root(), &new.realm_id, st_new.tag(), 0);
    assert_ne!(key_new.public(), key_same_tag.public());
}
