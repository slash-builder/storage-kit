//! A block names its partition by tag alone. These tests pin where that tag is bound and checked: in a grant, in the
//! keyring, in re-keying and in a partition bundle.

mod common;

use common::{realm, state, Steward};
use storage_kit::d1::*;

#[test]
fn a_grant_signs_its_tag() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let ring = steward.onboard(&mut st, "device-a");
    let g = st
        .grant_epoch(&steward.realm, &steward.key, 1, "device-a", 1)
        .unwrap();
    assert_eq!(&g.tag, st.tag());
    assert!(g.verify(&steward.certs()).is_ok());
    // Changing only the tag (the signature left alone) is a signature failure, not merely a failed HPKE open.
    let mut other = g.clone();
    other.tag = PartitionTag::from_bytes([0x11; 16]);
    assert_eq!(
        other.verify(&steward.certs()).unwrap_err(),
        D1Error::BadSignature
    );
    assert!(ring.holds(&st.id(), 1));
    assert_eq!(ring.tag_of(&st.id()), Some(*st.tag()));
    // The tag survives the wire form.
    let parsed = EpochGrant::from_canonical_bytes(&g.to_canonical_bytes()).unwrap();
    assert_eq!(parsed.tag, g.tag);
}

#[test]
fn a_partition_name_under_two_tags_is_in_dispute_in_either_order_until_one_certificate_stops_counting(
) {
    let steward = Steward::new();
    let other = steward.sibling();
    let (mut a, mut b) = (steward.private("person-a"), other.private("person-a"));
    assert_eq!(a.id(), b.id());
    assert_ne!(a.tag(), b.tag());
    let seed = *DeviceSealKey::generate().unwrap().to_bytes();
    let new_ring = || {
        let mut ring = steward.keyring(DeviceSealKey::from_bytes(seed));
        ring.add_certificate(other.key.cert()).unwrap();
        ring
    };
    let public = new_ring().public();
    steward.enrol(&mut a, "device-a", public).unwrap();
    other.enrol(&mut b, "device-a", public).unwrap();
    let g_a = a
        .grant_epoch(&steward.realm, &steward.key, 1, "device-a", 1)
        .unwrap();
    let g_b = b
        .grant_epoch(&other.realm, &other.key, 1, "device-a", 1)
        .unwrap();
    let (block_a, block_b) = (
        a.seal(&steward.realm, b"y").unwrap(),
        b.seal(&other.realm, b"x").unwrap(),
    );

    // The same device, the same signing root, a grant for the same name under a different tag: whichever arrives second is
    // an error, and the name is then bound to neither tag, however the two arrived.
    for order in [[&g_a, &g_b], [&g_b, &g_a]] {
        let mut ring = new_ring();
        assert_eq!(ring.accept(order[0]).unwrap(), GrantOutcome::Accepted);
        assert!(matches!(
            ring.accept(order[1]).unwrap_err(),
            D1Error::InvalidGrant(m) if m.contains("already bound")
        ));
        assert_eq!(ring.tag_of(&a.id()), None);
        assert!(!ring.holds(&a.id(), 1));
        assert!(matches!(ring.open(&block_a), Err(D1Error::KeyMissing(_))));
        assert!(matches!(ring.open(&block_b), Err(D1Error::KeyMissing(_))));
        // Both grants are held, so when the second steward's certificate is revoked the first binding counts again, with
        // nothing offered again, and the second tag's key is gone.
        ring.apply_revocation(&other.revocation(2, 3)).unwrap();
        assert_eq!(ring.tag_of(&a.id()), Some(*a.tag()));
        assert_eq!(&*ring.open(&block_a).unwrap(), b"y");
        assert!(matches!(ring.open(&block_b), Err(D1Error::KeyMissing(_))));
        // And the first steward's own certificate is the one that can be revoked instead.
        let mut ring = new_ring();
        ring.accept(order[0]).unwrap();
        let _ = ring.accept(order[1]);
        ring.apply_revocation(&steward.revocation(1, 3)).unwrap();
        assert_eq!(ring.tag_of(&b.id()), Some(*b.tag()));
        assert_eq!(&*ring.open(&block_b).unwrap(), b"x");
        assert!(matches!(ring.open(&block_a), Err(D1Error::KeyMissing(_))));
    }
}

#[test]
fn epoch_floors_are_per_partition_and_an_unknown_partition_is_key_missing() {
    let steward = Steward::new();
    let (mut a, mut b) = (steward.private("a"), steward.private("b"));
    let mut ring = steward.onboard(&mut a, "device-a");
    steward.enrol(&mut b, "device-a", ring.public()).unwrap();
    // `a` stays at epoch 1; `b` rotates to epoch 3.
    for _ in 0..2 {
        b.rotate(&steward.realm, &steward.key, 1).unwrap();
    }
    for e in 1..=3 {
        ring.accept(
            &b.grant_epoch(&steward.realm, &steward.key, 1, "device-a", e)
                .unwrap(),
        )
        .unwrap();
    }
    assert_eq!(ring.latest_epoch(&a.id()), Some(1));
    assert_eq!(ring.latest_epoch(&b.id()), Some(3));
    assert_eq!(ring.latest_epoch_for_tag(a.tag()), Some(1));
    assert_eq!(ring.latest_epoch_for_tag(b.tag()), Some(3));
    // b's floor does not block sealing at a's own epoch, and a's epoch does block b below its floor.
    assert!(ring.seal(&a.id(), 1, b"fine").is_ok());
    assert!(ring.seal_for_tag(a.tag(), 1, b"fine").is_ok());
    assert!(matches!(
        ring.seal(&b.id(), 2, b"stale"),
        Err(D1Error::EpochBelowMinimum {
            epoch: 2,
            minimum: 3
        })
    ));
    // A partition no grant named has no tag, no epoch and no key.
    let eve = "person:eve/private";
    assert_eq!(ring.tag_of(eve), None);
    assert_eq!(ring.latest_epoch(eve), None);
    assert!(!ring.holds(eve, 1));
    assert_eq!(
        ring.seal(eve, 1, b"x").unwrap_err(),
        D1Error::KeyMissing(eve.into())
    );
}

#[test]
fn rekeying_keeps_the_tag_and_refuses_another_partitions_block() {
    let steward = Steward::new();
    let (mut a, mut b) = (steward.private("a"), steward.private("b"));
    let mut ring = steward.onboard(&mut a, "device-a");
    let old = ring.seal(&a.id(), 1, b"old").unwrap();
    let rot = a.rotate(&steward.realm, &steward.key, 1).unwrap();
    common::deliver(&mut ring, &rot);
    let fresh = rekey_block(&old, &ring, &a).unwrap();
    assert_eq!((fresh.tag, fresh.epoch_id), (*a.tag(), 2));
    assert_eq!(&*ring.open(&fresh).unwrap(), b"old");

    // b's block is not a's, whatever the keyring holds.
    let ring_b = steward.onboard(&mut b, "device-a-b");
    let foreign = ring_b.seal(&b.id(), 1, b"b's").unwrap();
    assert!(matches!(
        rekey_block(&foreign, &ring_b, &a),
        Err(D1Error::InvalidPartition(_))
    ));
    assert!(rekey_block(&foreign, &ring_b, &b).is_ok());
}

#[test]
fn a_bundle_binds_its_tag_to_every_block_and_key() {
    let steward = Steward::new();
    let (mine, eve) = (steward.private("person-a"), steward.private("eve"));
    let b1 = mine.seal(&steward.realm, b"one").unwrap();
    let (bundle, key) =
        export_partition_bundle(&mine, &steward.realm, std::slice::from_ref(&b1)).unwrap();
    assert_eq!(bundle.tag, *mine.tag());
    let imported = import_partition_bundle(&bundle, &key).unwrap();
    assert_eq!(imported.tag, *mine.tag());
    assert_eq!(&*imported.open(0).unwrap(), b"one");

    // Relabelling the whole bundle (tag and every block header) as another partition's still fails: the wrapped epoch
    // keys were bound to the original tag.
    let mut relabelled = bundle.clone();
    relabelled.tag = *eve.tag();
    for b in &mut relabelled.blocks {
        b.tag = *eve.tag();
    }
    assert_eq!(
        import_partition_bundle(&relabelled, &key).err(),
        Some(D1Error::AeadAuthFailed)
    );

    // A block of another partition added to an imported bundle is refused by tag, before any key is tried.
    let mut imported = import_partition_bundle(&bundle, &key).unwrap();
    imported
        .blocks
        .push(eve.seal(&steward.realm, b"eve").unwrap());
    assert!(matches!(
        imported.open(1),
        Err(D1Error::InvalidPartition(_))
    ));
    assert_eq!(&*imported.open(0).unwrap(), b"one");
}

#[test]
fn the_steward_state_needs_a_canonical_kind() {
    let r = realm();
    for bad in [
        PartitionKind::PersonPrivate("PERSON-A".into()),
        PartitionKind::HouseholdShared("stewardship".into()),
    ] {
        assert!(matches!(
            PartitionState::new(&r, bad),
            Err(D1Error::InvalidPartition(_))
        ));
    }
    let good = state(&r, PartitionKind::person_private("person-a").unwrap());
    assert_eq!(
        *good.tag(),
        derive_partition_tag(&r, &PartitionKind::person_private("person-a").unwrap()).unwrap()
    );
}
