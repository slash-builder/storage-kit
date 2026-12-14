//! Wave 2B W2B-3 exit tests: D-1 encrypted blocks, epoch revocation, signed CAS heads, per-secret store, Recovery Card.

use ed25519_dalek::SigningKey;
use std::collections::BTreeMap;
use storage_kit::d1::block::MAX_DEVICES;
use storage_kit::d1::*;

fn signer() -> SigningKey {
    SigningKey::from_bytes(&random_bytes32().unwrap())
}

/// An explicit writer allowlist (`principal -> verifying key`): the only way to build a CAS or secret store.
fn writers(list: &[(&str, &SigningKey)]) -> BTreeMap<String, [u8; 32]> {
    list.iter()
        .map(|(p, k)| (p.to_string(), k.verifying_key().to_bytes()))
        .collect()
}

fn cas_for(list: &[(&str, &SigningKey)]) -> CasMutableStore {
    CasMutableStore::with_writers(writers(list))
}

fn secret() -> DeviceWrapSecret {
    DeviceWrapSecret::generate().unwrap()
}

fn realm() -> KRealm {
    KRealm::generate().unwrap()
}

fn private_state() -> PartitionState {
    PartitionState::new(PartitionKind::person_private("dj").unwrap())
}

// ---------------------------------------------------------------- D-1 block ------------------------------------

#[test]
fn block_roundtrip_canonical_bytes_and_hash() {
    let (realm, mut st) = (realm(), private_state());
    let s = secret();
    st.enroll("venus", s.clone()).unwrap();
    let block = st.seal(&realm, b"hello d1").unwrap();
    assert_eq!(block.version, 2);
    assert_eq!(block.ciphertext.len(), b"hello d1".len() + 16);
    assert_eq!(&*st.open(&realm, &block, "venus", &s).unwrap(), b"hello d1");

    let bytes = block.to_canonical_bytes();
    let parsed = D1Block::from_canonical_bytes(&bytes).unwrap();
    assert_eq!(parsed, block);
    assert_eq!(parsed.content_hash(), block.content_hash());
    assert_eq!(block.content_hash(), *blake3::hash(&bytes).as_bytes());

    // Randomized nonces: same plaintext, different ciphertext and address.
    let again = st.seal(&realm, b"hello d1").unwrap();
    assert_ne!(again.content_hash(), block.content_hash());
}

#[test]
fn wrong_epoch_key_fails_aead() {
    let (realm, mut st) = (realm(), private_state());
    let s = secret();
    st.enroll("venus", s.clone()).unwrap();
    let block = st.seal(&realm, b"x").unwrap();
    let wrong = derive_epoch_key(&realm, &st.id(), block.epoch_id + 1);
    assert_eq!(
        block.open(&wrong, "venus", &s).unwrap_err(),
        D1Error::AeadAuthFailed
    );
    // Different realm, different partition id: also fails.
    let other_realm = derive_epoch_key(&KRealm::generate().unwrap(), &st.id(), block.epoch_id);
    assert_eq!(
        block.open(&other_realm, "venus", &s).unwrap_err(),
        D1Error::AeadAuthFailed
    );
    // Right epoch key but wrong device secret.
    let good = derive_epoch_key(&realm, &st.id(), block.epoch_id);
    assert_eq!(
        block.open(&good, "venus", &secret()).unwrap_err(),
        D1Error::AeadAuthFailed
    );
}

#[test]
fn tampering_with_header_aad_or_ciphertext_fails_aead() {
    let (realm, mut st) = (realm(), private_state());
    let s = secret();
    st.enroll("venus", s.clone()).unwrap();
    st.enroll("earth", secret()).unwrap();
    let block = st.seal(&realm, b"payload").unwrap();
    let k = st.epoch_key(&realm);
    assert!(block.open(&k, "venus", &s).is_ok());

    let mut t = block.clone();
    t.epoch_id += 1;
    assert_eq!(
        t.open(&k, "venus", &s).unwrap_err(),
        D1Error::AeadAuthFailed
    );

    let mut t = block.clone();
    t.partition = "person:eve/private".into();
    assert_eq!(
        t.open(&k, "venus", &s).unwrap_err(),
        D1Error::AeadAuthFailed
    );

    let mut t = block.clone();
    t.nonce[0] ^= 1;
    assert_eq!(
        t.open(&k, "venus", &s).unwrap_err(),
        D1Error::AeadAuthFailed
    );

    let mut t = block.clone();
    *t.ciphertext.last_mut().unwrap() ^= 1; // tag
    assert_eq!(
        t.open(&k, "venus", &s).unwrap_err(),
        D1Error::AeadAuthFailed
    );

    let mut t = block.clone();
    t.ciphertext[0] ^= 1;
    assert_eq!(
        t.open(&k, "venus", &s).unwrap_err(),
        D1Error::AeadAuthFailed
    );

    // The realm-recovery wrap is authenticated too: bit flips, and moving it to another epoch or partition, fail.
    assert!(block.open_with_realm(&realm).is_ok());
    let mut t = block.clone();
    t.realm_wrap.wrapped_dek[0] ^= 1;
    assert_eq!(
        t.open_with_realm(&realm).unwrap_err(),
        D1Error::AeadAuthFailed
    );
    let mut t = block.clone();
    t.realm_wrap.nonce[0] ^= 1;
    assert_eq!(
        t.open_with_realm(&realm).unwrap_err(),
        D1Error::AeadAuthFailed
    );
    let mut t = block.clone();
    t.epoch_id += 1;
    assert_eq!(
        t.open_with_realm(&realm).unwrap_err(),
        D1Error::AeadAuthFailed
    );
    let mut t = block.clone();
    t.partition = "person:eve/private".into();
    assert_eq!(
        t.open_with_realm(&realm).unwrap_err(),
        D1Error::AeadAuthFailed
    );
    // A different realm cannot use the recovery wrap.
    assert_eq!(
        block
            .open_with_realm(&KRealm::generate().unwrap())
            .unwrap_err(),
        D1Error::AeadAuthFailed
    );

    let mut t = block.clone();
    t.wrapped_keys[1].wrapped_dek[0] ^= 1; // venus sorts after earth
    assert_eq!(
        t.open(&k, "venus", &s).unwrap_err(),
        D1Error::AeadAuthFailed
    );

    // A wrapped key cannot be re-labelled for another device: the device id is in the wrap AAD.
    let mut t = block.clone();
    let stolen = t
        .wrapped_keys
        .iter()
        .find(|w| w.device_id == "earth")
        .unwrap()
        .clone();
    t.wrapped_keys.retain(|w| w.device_id != "venus");
    t.wrapped_keys.push(WrappedDeviceKey {
        device_id: "venus".into(),
        ..stolen
    });
    assert_eq!(
        t.open(&k, "venus", &s).unwrap_err(),
        D1Error::AeadAuthFailed
    );
}

#[test]
fn canonical_parser_is_strict_and_bounded() {
    let (realm, mut st) = (realm(), private_state());
    st.enroll("a", secret()).unwrap();
    st.enroll("b", secret()).unwrap();
    let bytes = st.seal(&realm, b"p").unwrap().to_canonical_bytes();

    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(D1Block::from_canonical_bytes(&trailing).is_err());
    assert!(D1Block::from_canonical_bytes(&bytes[..bytes.len() - 1]).is_err());
    assert!(D1Block::from_canonical_bytes(&[]).is_err());
    let mut bad_magic = bytes.clone();
    bad_magic[0] ^= 1;
    assert!(D1Block::from_canonical_bytes(&bad_magic).is_err());

    // Duplicate / unsorted wrapped keys are rejected.
    let mut b = D1Block::from_canonical_bytes(&bytes).unwrap();
    b.wrapped_keys.reverse();
    assert!(D1Block::from_canonical_bytes(&b.to_canonical_bytes()).is_err());
    let dup = b.wrapped_keys[0].clone();
    b.wrapped_keys.push(dup);
    assert!(D1Block::from_canonical_bytes(&b.to_canonical_bytes()).is_err());
}

#[test]
fn device_count_is_bounded() {
    let mut st = private_state();
    for i in 0..MAX_DEVICES {
        st.enroll(&format!("d{i}"), secret()).unwrap();
    }
    assert_eq!(
        st.enroll("one-too-many", secret()).unwrap_err(),
        D1Error::TooManyDevices(MAX_DEVICES)
    );
}

#[test]
fn key_types_are_redacted_in_debug() {
    let k = KRealm::generate().unwrap();
    assert_eq!(format!("{k:?}"), "KRealm([redacted])");
}

// ---------------------------------------------------------------- partitions + 3.1A ----------------------------

#[test]
fn partition_ids_and_slug_validation() {
    assert_eq!(
        PartitionKind::person_private("dj").unwrap().id(),
        "person:dj/private"
    );
    assert_eq!(
        PartitionKind::household_shared("media").unwrap().id(),
        "household/media"
    );
    assert_eq!(
        PartitionKind::HouseholdStewardship.id(),
        "household/stewardship"
    );
    for id in [
        "person:dj/private",
        "household/media",
        "household/stewardship",
    ] {
        assert_eq!(PartitionKind::parse(id).unwrap().id(), id);
    }
    let long = "a".repeat(65);
    for bad in [
        "",
        "Dj",
        "a/b",
        "a b",
        "-x",
        "x-",
        "../x",
        "x\0",
        long.as_str(),
    ] {
        assert!(PartitionKind::person_private(bad).is_err(), "{bad:?}");
        assert!(PartitionKind::household_shared(bad).is_err(), "{bad:?}");
    }
    assert!(PartitionKind::household_shared("stewardship").is_err());
    assert!(PartitionKind::parse("person:dj").is_err());
    assert!(PartitionKind::parse("other/x").is_err());
}

#[test]
fn partition_keys_are_independent() {
    let r = realm();
    let a = derive_epoch_key(&r, "person:dj/private", 1);
    assert_eq!(
        a.as_bytes(),
        derive_epoch_key(&r, "person:dj/private", 1).as_bytes()
    );
    assert_ne!(
        a.as_bytes(),
        derive_epoch_key(&r, "person:dj/private", 2).as_bytes()
    );
    assert_ne!(
        a.as_bytes(),
        derive_epoch_key(&r, "household/media", 1).as_bytes()
    );
}

#[test]
fn revoked_device_cannot_read_new_blocks_and_rekey_works() {
    let (realm, mut st) = (realm(), private_state());
    let (venus, earth) = (secret(), secret());
    st.enroll("venus", venus.clone()).unwrap();
    st.enroll("earth", earth.clone()).unwrap();

    let old = st.seal(&realm, b"old secret").unwrap();
    assert_eq!(old.epoch_id, 1);
    let earth_k1 = st.epoch_key(&realm); // what the device legitimately held at epoch 1

    assert_eq!(st.revoke_device("earth").unwrap(), 2);
    assert!(!st.is_enrolled("earth"));
    assert_eq!(
        st.revoke_device("earth").unwrap_err(),
        D1Error::KeyMissing("earth".into())
    );

    let new = st.seal(&realm, b"new secret").unwrap();
    assert_eq!(new.epoch_id, 2);
    assert!(new.wrapped_keys.iter().all(|w| w.device_id != "earth"));

    // Revoked device, armed with its own secret and the old epoch key: KeyMissing on every new block.
    assert_eq!(
        new.open(&earth_k1, "earth", &earth).unwrap_err(),
        D1Error::KeyMissing("earth".into())
    );
    // If it grafts a wrapped key onto the new block, the epoch/AAD binding still defeats it.
    let mut forged = new.clone();
    let mut graft = old
        .wrapped_keys
        .iter()
        .find(|w| w.device_id == "earth")
        .unwrap()
        .clone();
    graft.device_id = "earth".into();
    forged.wrapped_keys.push(graft);
    forged
        .wrapped_keys
        .sort_by(|a, b| a.device_id.cmp(&b.device_id));
    assert_eq!(
        forged.open(&earth_k1, "earth", &earth).unwrap_err(),
        D1Error::AeadAuthFailed
    );

    // Lazy rotation: old data is untouched, and the remaining device reads both epochs.
    assert_eq!(
        &*st.open(&realm, &old, "venus", &venus).unwrap(),
        b"old secret"
    );
    assert_eq!(
        &*st.open(&realm, &new, "venus", &venus).unwrap(),
        b"new secret"
    );
    assert_eq!(
        &*old.open(&earth_k1, "earth", &earth).unwrap(),
        b"old secret"
    );

    // Background re-key moves the old block to epoch 2 and evicts the revoked device.
    let rekeyed = rekey_block(&old, "venus", &venus, &st, &realm).unwrap();
    assert_eq!(rekeyed.epoch_id, 2);
    assert_ne!(rekeyed.content_hash(), old.content_hash());
    assert_eq!(
        &*st.open(&realm, &rekeyed, "venus", &venus).unwrap(),
        b"old secret"
    );
    assert_eq!(
        rekeyed.open(&earth_k1, "earth", &earth).unwrap_err(),
        D1Error::KeyMissing("earth".into())
    );
}

#[test]
fn person_private_exports_cleanly_and_household_is_not_detachable() {
    let realm = realm();
    let (mut mine, mut shared, mut stew) = (
        private_state(),
        PartitionState::new(PartitionKind::household_shared("media").unwrap()),
        PartitionState::new(PartitionKind::HouseholdStewardship),
    );
    let dev = secret();
    for st in [&mut mine, &mut shared, &mut stew] {
        st.enroll("venus", dev.clone()).unwrap();
    }
    let b1 = mine.seal(&realm, b"diary 1").unwrap();
    mine.enroll("phone", secret()).unwrap();
    let b2 = mine.seal(&realm, b"diary 2").unwrap();
    let household_block = shared.seal(&realm, b"family photos").unwrap();

    let (bundle, bundle_key) =
        export_partition_bundle(&mine, &realm, &[b1.clone(), b2.clone()]).unwrap();
    assert_eq!(bundle.partition, "person:dj/private");
    assert!(bundle
        .blocks
        .iter()
        .all(|b| b.partition == "person:dj/private"));

    let imported = import_partition_bundle(&bundle, &bundle_key).unwrap();
    assert_eq!(&*imported.open(0, "venus", &dev).unwrap(), b"diary 1");
    assert_eq!(&*imported.open(1, "venus", &dev).unwrap(), b"diary 2");
    let wrong_key = BundleKey::from_bytes(random_bytes32().unwrap());
    assert_eq!(
        import_partition_bundle(&bundle, &wrong_key).err(),
        Some(D1Error::AeadAuthFailed)
    );

    // Detaching changes nothing in household/*.
    assert_eq!(
        &*shared
            .open(&realm, &household_block, "venus", &dev)
            .unwrap(),
        b"family photos"
    );
    // The household partitions cannot be exported, and a stray household block cannot ride along.
    assert!(matches!(
        export_partition_bundle(&shared, &realm, std::slice::from_ref(&household_block)),
        Err(D1Error::NotDetachable(_))
    ));
    assert!(matches!(
        export_partition_bundle(&stew, &realm, &[]),
        Err(D1Error::NotDetachable(_))
    ));
    assert!(matches!(
        export_partition_bundle(&mine, &realm, &[b1, household_block]),
        Err(D1Error::InvalidPartition(_))
    ));
}

// ---------------------------------------------------------------- CAS (3.2A) -----------------------------------

fn upd(s: &SigningKey, rev: u64, prev: Option<[u8; 32]>, target: u8) -> CasUpdate {
    CasUpdate::sign(
        s,
        "venus",
        "household/media",
        "topology/main",
        rev,
        prev,
        [target; 32],
    )
}

#[test]
fn cas_chain_is_monotonic_and_linear() {
    let s = signer();
    let mut cas = cas_for(&[("venus", &s)]);
    let CasResult::Applied { head: h1 } = cas.apply(upd(&s, 1, None, 1)).unwrap() else {
        panic!()
    };
    assert_eq!(h1.rev, 1);
    let CasResult::Applied { head: h2 } = cas.apply(upd(&s, 2, Some(h1.record_hash), 2)).unwrap()
    else {
        panic!()
    };
    assert_eq!(
        cas.head("household/media", "topology/main"),
        Some(h2.clone())
    );

    // rev <= current is rejected (older, equal-replay).
    assert!(matches!(
        cas.apply(upd(&s, 1, None, 1)),
        Err(D1Error::StaleRev { .. })
    ));
    assert!(matches!(
        cas.apply(
            cas.head_update("household/media", "topology/main")
                .unwrap()
                .clone()
        ),
        Err(D1Error::StaleRev { .. })
    ));
    // A correctly linked update may not skip revisions.
    assert!(matches!(
        cas.apply(upd(&s, 4, Some(h2.record_hash), 4)),
        Err(D1Error::RevGap {
            rev: 4,
            expected: 3
        })
    ));
    assert_eq!(cas.head("household/media", "topology/main").unwrap().rev, 2);
}

#[test]
fn cas_rejects_structurally_invalid_updates() {
    let s = signer();
    let mut cas = cas_for(&[("venus", &s)]);
    assert_eq!(
        cas.apply(upd(&s, 0, None, 1)).unwrap_err(),
        D1Error::ZeroRev
    );
    assert_eq!(
        cas.apply(upd(&s, 1, Some([9; 32]), 1)).unwrap_err(),
        D1Error::InvalidPrev(1)
    );
    assert_eq!(
        cas.apply(upd(&s, 2, None, 1)).unwrap_err(),
        D1Error::InvalidPrev(2)
    );
    // `.conflicts` is the quarantine namespace and may not be used as (part of) a real key.
    for bad_key in [
        "",
        "/abs",
        "a/../b",
        "a//b",
        "a b",
        ".conflicts",
        ".conflicts/topology/main",
        "topology/.conflicts/abc",
        "topology/.conflictsfoo",
    ] {
        let u = CasUpdate::sign(&s, "venus", "household/media", bad_key, 1, None, [1; 32]);
        assert!(
            matches!(cas.apply(u), Err(D1Error::InvalidKey(_))),
            "{bad_key:?}"
        );
    }
    assert!(cas.head("household/media", "topology/main").is_none());
}

#[test]
fn cas_rejects_bad_signatures() {
    let s = signer();
    let mut cas = cas_for(&[("venus", &s)]);
    let mut u = upd(&s, 1, None, 1);
    u.signature[10] ^= 1;
    assert_eq!(cas.apply(u).unwrap_err(), D1Error::BadSignature);

    // Any signed field changed after signing.
    for mutate in [
        (|u: &mut CasUpdate| u.target_block_hash[0] ^= 1) as fn(&mut CasUpdate),
        |u| u.key = "topology/other".into(),
        |u| u.partition = "household/other".into(),
        |u| u.writer_principal = "earth".into(),
    ] {
        let mut u = upd(&s, 1, None, 1);
        mutate(&mut u);
        assert_eq!(cas.apply(u).unwrap_err(), D1Error::BadSignature);
    }
    // Signature by a different key than the claimed pubkey.
    let mut u = upd(&s, 1, None, 1);
    u.writer_pubkey = signer().verifying_key().to_bytes();
    assert_eq!(cas.apply(u).unwrap_err(), D1Error::BadSignature);
    // Domain separation: signing the bytes without the domain prefix does not verify.
    assert!(upd(&s, 1, None, 1)
        .signing_bytes()
        .starts_with(b"benixos-d1-cas-v1\0"));
}

#[test]
fn cas_writer_allowlist() {
    let (good, evil) = (signer(), signer());
    let mut cas = cas_for(&[("venus", &good)]);
    assert!(matches!(
        cas.apply(upd(&evil, 1, None, 1)),
        Err(D1Error::UnauthorizedWriter(_))
    ));
    assert!(cas.apply(upd(&good, 1, None, 1)).is_ok());

    // The allowlist is mandatory and fails closed: an empty one accepts nothing, a right key under the wrong
    // principal name is refused, and a valid signature from an unknown key is never accepted by default.
    let mut empty = cas_for(&[]);
    assert!(matches!(
        empty.apply(upd(&good, 1, None, 1)),
        Err(D1Error::UnauthorizedWriter(_))
    ));
    let mut wrong_name = cas_for(&[("earth", &good)]);
    assert!(matches!(
        wrong_name.apply(upd(&good, 1, None, 1)),
        Err(D1Error::UnauthorizedWriter(_))
    ));

    // Writers can be added and removed explicitly (by principal, or by verifying key).
    let mut cas = cas_for(&[]);
    cas.add_writer("venus", &good.verifying_key());
    assert!(cas.is_authorized("venus", &good.verifying_key().to_bytes()));
    assert!(cas.apply(upd(&good, 1, None, 1)).is_ok());
    assert!(cas.remove_writer("venus"));
    assert!(!cas.remove_writer("venus"));
    let h = cas.head("household/media", "topology/main").unwrap();
    assert!(matches!(
        cas.apply(upd(&good, 2, Some(h.record_hash), 2)),
        Err(D1Error::UnauthorizedWriter(_))
    ));
    cas.add_writer("venus", &good.verifying_key());
    cas.add_writer("venus-alias", &good.verifying_key());
    assert_eq!(cas.remove_writer_key(&good.verifying_key()), 2);
    assert!(!cas.is_authorized("venus", &good.verifying_key().to_bytes()));
}

#[test]
fn sibling_updates_converge_on_lowest_hash_with_the_loser_quarantined() {
    // Two valid concurrent updates on the same parent (same rev, same prev_hash): a sibling conflict.
    let (a, b) = (signer(), signer());
    let (p, k) = ("household/media", "topology/main");
    let both = [("venus", &a), ("earth", &b)];

    // rev 1 siblings (no parent) and rev 2 siblings (shared parent) must both converge.
    for with_parent in [false, true] {
        let (mut r1, mut r2) = (cas_for(&both), cas_for(&both));
        let (rev, prev) = if with_parent {
            let root = CasUpdate::sign(&a, "venus", p, k, 1, None, [1; 32]);
            let root_hash = root.record_hash();
            r1.apply(root.clone()).unwrap();
            r2.apply(root).unwrap();
            (2, Some(root_hash))
        } else {
            (1, None)
        };
        let x = CasUpdate::sign(&a, "venus", p, k, rev, prev, [10; 32]);
        let y = CasUpdate::sign(&b, "earth", p, k, rev, prev, [20; 32]);
        let (lo, hi) = if x.record_hash() < y.record_hash() {
            (x.clone(), y.clone())
        } else {
            (y.clone(), x.clone())
        };

        // Replica A sees X then Y; replica B sees Y then X.
        r1.apply(x.clone()).unwrap();
        let second = r1.apply(y.clone()).unwrap();
        r2.apply(y.clone()).unwrap();
        r2.apply(x.clone()).unwrap();

        assert!(matches!(second, CasResult::ConflictQuarantined { .. }));
        for r in [&r1, &r2] {
            let head = r.head(p, k).unwrap();
            assert_eq!(
                head.record_hash,
                lo.record_hash(),
                "lowest hash is the head"
            );
            assert_eq!(r.head_update(p, k), Some(&lo));
            // The loser is quarantined, never dropped, and sits at its `.conflicts/<key>/<hash>` path.
            assert_eq!(r.list_conflicts(p, k), vec![&hi]);
            assert_eq!(
                hi.conflict_path(),
                format!(".conflicts/{k}/{}", hex::encode(hi.record_hash()))
            );
        }
        // Whole-state equality, not just per-key spot checks.
        assert_eq!(
            r1.head_updates().collect::<Vec<_>>(),
            r2.head_updates().collect::<Vec<_>>()
        );
        assert_eq!(
            r1.conflict_updates().collect::<Vec<_>>(),
            r2.conflict_updates().collect::<Vec<_>>()
        );

        // Re-delivery is idempotent in both directions.
        let before = r1.conflict_updates().count();
        r1.apply(hi.clone()).unwrap();
        assert!(r1.apply(lo.clone()).is_err()); // exact replay of the head
        assert_eq!(r1.conflict_updates().count(), before);
    }
}

#[test]
fn secret_replicas_converge_after_concurrent_edits_in_either_sync_order() {
    let (realm, st, dev, s) = secret_env();
    let (mut a, mut b) = (
        SecretStore::new(&st, writers(&[("venus", &s)])),
        SecretStore::new(&st, writers(&[("venus", &s)])),
    );
    a.put(&st, &realm, &s, "venus", "wifi", b"v1").unwrap();
    b.sync_from(&a);
    a.put(&st, &realm, &s, "venus", "wifi", b"from-a").unwrap();
    b.put(&st, &realm, &s, "venus", "wifi", b"from-b").unwrap();

    a.sync_from(&b);
    b.sync_from(&a);
    let key = "secret/wifi";
    let (ha, hb) = (
        a.cas().head(&st.id(), key).unwrap(),
        b.cas().head(&st.id(), key).unwrap(),
    );
    assert_eq!(ha, hb, "same head on both replicas");
    let (ca, cb) = (
        a.cas().list_conflicts(&st.id(), key),
        b.cas().list_conflicts(&st.id(), key),
    );
    assert_eq!(ca.len(), 1);
    assert_eq!(ca, cb, "same quarantined conflict on both replicas");
    // Both replicas can read the winning value; the loser's block was replicated too.
    let va = a.get(&st, &realm, "wifi", "venus", &dev).unwrap();
    let vb = b.get(&st, &realm, "wifi", "venus", &dev).unwrap();
    assert_eq!(va, vb);
    assert!(a
        .blocks()
        .any(|bl| bl.content_hash() == ca[0].target_block_hash));
    assert!(b
        .blocks()
        .any(|bl| bl.content_hash() == cb[0].target_block_hash));
}

#[test]
fn diverged_updates_are_quarantined_not_lost_and_resolvable() {
    let (a, b) = (signer(), signer());
    let mut cas = cas_for(&[("venus", &a), ("earth", &b)]);
    let (p, k) = ("household/media", "topology/main");
    let CasResult::Applied { head: h1 } = cas.apply(upd(&a, 1, None, 1)).unwrap() else {
        panic!()
    };
    let CasResult::Applied { head: h2 } = cas.apply(upd(&a, 2, Some(h1.record_hash), 2)).unwrap()
    else {
        panic!()
    };

    // Offline writer B built rev 2 on a different ancestry (not a sibling of h2, so no tie-break): quarantined.
    let fork = CasUpdate::sign(&b, "earth", p, k, 2, Some([5; 32]), [7; 32]);
    let fork_id = fork.record_hash();
    let r = cas.apply(fork.clone()).unwrap();
    assert_eq!(
        r,
        CasResult::ConflictQuarantined {
            conflict_id: fork_id,
            current_head: Some(h2.clone())
        }
    );
    assert_eq!(cas.head(p, k), Some(h2.clone()), "head must not move");
    assert_eq!(cas.list_conflicts(p, k), vec![&fork]);
    assert_eq!(
        fork.conflict_path(),
        format!(".conflicts/{k}/{}", hex::encode(fork_id))
    );

    // A higher rev built on a stale ancestor is quarantined too, and re-submitting is idempotent.
    let far = CasUpdate::sign(&b, "earth", p, k, 5, Some(h1.record_hash), [8; 32]);
    assert!(matches!(
        cas.apply(far).unwrap(),
        CasResult::ConflictQuarantined { .. }
    ));
    cas.apply(fork.clone()).unwrap();
    assert_eq!(cas.list_conflicts(p, k).len(), 2);

    // Resolve: the caller gets the update back, merges, and re-signs on top of the head.
    let taken = cas.resolve_conflict(p, k, fork_id).unwrap();
    assert_eq!(taken, fork);
    assert_eq!(cas.list_conflicts(p, k).len(), 1);
    assert_eq!(
        cas.resolve_conflict(p, k, fork_id).unwrap_err(),
        D1Error::ConflictNotFound
    );
    let merged = CasUpdate::sign(&a, "venus", p, k, 3, Some(h2.record_hash), [9; 32]);
    assert!(matches!(
        cas.apply(merged).unwrap(),
        CasResult::Applied { .. }
    ));

    // Conflicts on another key do not leak.
    assert!(cas.list_conflicts(p, "other").is_empty());
}

// ---------------------------------------------------------------- SecretStore (3.3A) ---------------------------

fn secret_env() -> (KRealm, PartitionState, DeviceWrapSecret, SigningKey) {
    let (realm, mut st) = (
        realm(),
        PartitionState::new(PartitionKind::HouseholdStewardship),
    );
    let dev = secret();
    st.enroll("venus", dev.clone()).unwrap();
    (realm, st, dev, signer())
}

#[test]
fn one_block_per_secret_and_concurrent_additions_merge_cleanly() {
    let (realm, st, dev, s) = secret_env();
    let (mut a, mut b) = (
        SecretStore::new(&st, writers(&[("venus", &s)])),
        SecretStore::new(&st, writers(&[("venus", &s)])),
    );

    a.put(&st, &realm, &s, "venus", "wifi", b"hunter2").unwrap();
    b.put(&st, &realm, &s, "venus", "bank", b"correct horse")
        .unwrap();
    assert_ne!(
        a.block("wifi").unwrap().content_hash(),
        b.block("bank").unwrap().content_hash()
    );
    assert_eq!(a.cas().head(&st.id(), "secret/wifi").unwrap().rev, 1);

    let ra = a.sync_from(&b);
    let rb = b.sync_from(&a);
    assert!(ra
        .iter()
        .chain(rb.iter())
        .all(|r| matches!(r, Ok(CasResult::Applied { .. }))));
    for store in [&a, &b] {
        let mut names = store.names();
        names.sort();
        assert_eq!(names, ["bank", "wifi"]);
        assert_eq!(
            &*store.get(&st, &realm, "wifi", "venus", &dev).unwrap(),
            b"hunter2"
        );
        assert_eq!(
            &*store.get(&st, &realm, "bank", "venus", &dev).unwrap(),
            b"correct horse"
        );
        assert!(store
            .cas()
            .list_conflicts(&st.id(), "secret/wifi")
            .is_empty());
        assert!(store
            .cas()
            .list_conflicts(&st.id(), "secret/bank")
            .is_empty());
    }

    // Updating one secret leaves the other block untouched, and a peer that is behind just fast-forwards.
    let bank_before = a.block("bank").unwrap().content_hash();
    a.put(&st, &realm, &s, "venus", "wifi", b"hunter3").unwrap();
    assert_eq!(a.block("bank").unwrap().content_hash(), bank_before);
    assert!(b
        .sync_from(&a)
        .iter()
        .all(|r| matches!(r, Ok(CasResult::Applied { .. }))));
    assert_eq!(
        &*b.get(&st, &realm, "wifi", "venus", &dev).unwrap(),
        b"hunter3"
    );
}

#[test]
fn same_secret_edited_on_two_replicas_is_quarantined() {
    let (realm, st, _dev, s) = secret_env();
    let (mut a, mut b) = (
        SecretStore::new(&st, writers(&[("venus", &s)])),
        SecretStore::new(&st, writers(&[("venus", &s)])),
    );
    a.put(&st, &realm, &s, "venus", "wifi", b"v1").unwrap();
    b.sync_from(&a);
    a.put(&st, &realm, &s, "venus", "wifi", b"from-a").unwrap();
    b.put(&st, &realm, &s, "venus", "wifi", b"from-b").unwrap();
    let res = a.sync_from(&b);
    assert!(matches!(
        res.as_slice(),
        [Ok(CasResult::ConflictQuarantined { .. })]
    ));
    assert_eq!(a.cas().list_conflicts(&st.id(), "secret/wifi").len(), 1);
}

#[test]
fn revoked_device_cannot_read_secrets_written_after_revocation() {
    let (realm, mut st, dev, s) = secret_env();
    let earth = secret();
    st.enroll("earth", earth.clone()).unwrap();
    let earth_old_key = st.epoch_key(&realm);
    let mut store = SecretStore::new(&st, writers(&[("venus", &s)]));
    store.put(&st, &realm, &s, "venus", "before", b"1").unwrap();
    assert!(store.get(&st, &realm, "before", "earth", &earth).is_ok());

    st.revoke_device("earth").unwrap();
    store.put(&st, &realm, &s, "venus", "after", b"2").unwrap();
    assert_eq!(
        store
            .get(&st, &realm, "after", "earth", &earth)
            .unwrap_err(),
        D1Error::KeyMissing("earth".into())
    );
    assert_eq!(
        store
            .block("after")
            .unwrap()
            .open(&earth_old_key, "earth", &earth)
            .unwrap_err(),
        D1Error::KeyMissing("earth".into())
    );
    assert_eq!(
        &*store.get(&st, &realm, "after", "venus", &dev).unwrap(),
        b"2"
    );
    assert!(matches!(
        store.get(&st, &realm, "nope", "venus", &dev),
        Err(D1Error::SecretNotFound(_))
    ));
    assert!(store
        .put(&st, &realm, &s, "venus", "Bad Name", b"x")
        .is_err());
}

// ---------------------------------------------------------------- Recovery (3.4A+seam) -------------------------

#[test]
fn recovery_card_qr_and_human_code_roundtrip() {
    let realm = realm();
    let (card, wrapped) = RecoveryCard::create_for_realm(&realm).unwrap();

    let qr = card.to_qr_payload();
    assert!(qr.starts_with(QR_PREFIX) && qr.starts_with("benixos-recovery:v1:"));
    let from_qr = RecoveryCard::from_qr_payload(&qr).unwrap();
    assert_eq!(
        from_qr.recover_realm(&wrapped).unwrap().as_bytes(),
        realm.as_bytes()
    );

    let code = card.to_human_code();
    assert!(code.split('-').all(|g| g.len() <= 6
        && g.chars()
            .all(|c| c.is_ascii_uppercase() || ('2'..='7').contains(&c))));
    let from_code = RecoveryCard::from_human_code(&code).unwrap();
    assert_eq!(
        from_code.recover_realm(&wrapped).unwrap().as_bytes(),
        realm.as_bytes()
    );
    // Lower-case, spaces and missing dashes are tolerated; both forms are the same card.
    let sloppy = code.to_lowercase().replace('-', " ");
    assert_eq!(
        RecoveryCard::from_human_code(&sloppy)
            .unwrap()
            .to_qr_payload(),
        qr
    );
    assert_eq!(from_code.to_human_code(), code);
    assert_eq!(from_qr.recovery_id(), card.recovery_id());

    // The wrapped blob survives serialization.
    let again = WrappedRecovery::from_bytes(&wrapped.to_bytes()).unwrap();
    assert_eq!(again, wrapped);
}

#[test]
fn recovery_code_rejects_wrong_check_digit_and_garbage() {
    let (card, wrapped) = RecoveryCard::create_for_realm(&realm()).unwrap();
    let code = card.to_human_code();

    // Change one character to another valid base32 character.
    let mut chars: Vec<char> = code.chars().collect();
    chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
    let typo: String = chars.into_iter().collect();
    assert!(matches!(
        RecoveryCard::from_human_code(&typo),
        Err(D1Error::BadRecoveryCode(_))
    ));
    // Invalid characters, truncation, and extra data.
    assert!(RecoveryCard::from_human_code(&code.replace('A', "1")).is_err() || !code.contains('A'));
    assert!(RecoveryCard::from_human_code(&code[..code.len() - 3]).is_err());
    assert!(RecoveryCard::from_human_code(&format!("{code}AA")).is_err());
    assert!(RecoveryCard::from_human_code("").is_err());

    let qr = card.to_qr_payload();
    assert!(RecoveryCard::from_qr_payload(&qr.replace("v1", "v2")).is_err());
    let mut bytes: Vec<char> = qr.chars().collect();
    let i = QR_PREFIX.len() + 3;
    bytes[i] = if bytes[i] == 'A' { 'B' } else { 'A' };
    let tampered: String = bytes.into_iter().collect();
    assert!(RecoveryCard::from_qr_payload(&tampered).is_err());

    // A different card cannot open this blob; neither can a tampered blob.
    let (other, _) = RecoveryCard::create_for_realm(&realm()).unwrap();
    assert!(other.recover(&wrapped, KeyPurpose::Realm).is_err());
    let mut bad = wrapped.clone();
    bad.ciphertext[0] ^= 1;
    assert_eq!(
        card.recover(&bad, KeyPurpose::Realm).unwrap_err(),
        D1Error::AeadAuthFailed
    );
}

#[test]
fn escrow_seam_only_ever_sees_wrapped_blobs() {
    let realm = realm();
    let (card, wrapped) = RecoveryCard::create_for_realm(&realm).unwrap();
    let escrow = InMemoryEscrow::new();
    let provider: &dyn RecoveryEscrowProvider = &escrow;

    // Real data sealed before the disaster, for devices that will not survive it.
    let mut old_state = private_state();
    old_state.enroll("venus", secret()).unwrap();
    let pre_block = old_state.seal(&realm, b"pre-disaster diary").unwrap();
    drop(old_state);

    provider.store_wrapped_recovery(&wrapped).unwrap();
    assert!(provider
        .fetch_wrapped_recovery(&[0u8; 16])
        .unwrap()
        .is_none());

    // Everything the escrow holds is the AEAD blob: no realm key and no recovery secret in it.
    let held = escrow.raw_contents();
    assert_eq!(held.len(), 1);
    let contains = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    assert!(!contains(&held[0], realm.as_bytes()));
    assert!(!contains(
        &held[0],
        &card.to_qr_payload().as_bytes()[QR_PREFIX.len()..]
    ));

    // Disaster: only the printed card and the escrow survive.
    let printed = card.to_human_code();
    let fetched = provider
        .fetch_wrapped_recovery(&card.recovery_id())
        .unwrap()
        .unwrap();
    let restored = RecoveryCard::from_human_code(&printed)
        .unwrap()
        .recover_realm(&fetched)
        .unwrap();
    assert_eq!(restored.as_bytes(), realm.as_bytes());
    // Not just equal key bytes: the recovered realm decrypts a real pre-disaster block with no device at all.
    let fresh = private_state();
    assert_eq!(
        &*fresh.open_with_realm(&restored, &pre_block).unwrap(),
        b"pre-disaster diary"
    );

    assert!(provider
        .delete_wrapped_recovery(&card.recovery_id())
        .unwrap());
    assert!(!provider
        .delete_wrapped_recovery(&card.recovery_id())
        .unwrap());
    assert!(provider
        .fetch_wrapped_recovery(&card.recovery_id())
        .unwrap()
        .is_none());
}

#[test]
fn stewardship_key_can_have_its_own_card() {
    let realm = realm();
    let st = PartitionState::new(PartitionKind::HouseholdStewardship);
    let k = st.epoch_key(&realm);
    let (card, wrapped) = RecoveryCard::create(k.as_bytes(), KeyPurpose::Stewardship).unwrap();
    assert_eq!(
        &*card.recover(&wrapped, KeyPurpose::Stewardship).unwrap(),
        k.as_bytes()
    );
    assert_eq!(wrapped.version, WRAPPED_VERSION);

    // A stewardship blob can never come out of `recover_realm` (or any other purpose).
    assert!(matches!(
        card.recover_realm(&wrapped),
        Err(D1Error::PurposeMismatch { .. })
    ));
    assert!(matches!(
        card.recover(&wrapped, KeyPurpose::Custom(7)),
        Err(D1Error::PurposeMismatch { .. })
    ));
    // Relabelling the blob does not help: purpose and version are in the AEAD AAD.
    let mut relabeled = wrapped.clone();
    relabeled.purpose = KeyPurpose::Realm;
    assert_eq!(
        card.recover_realm(&relabeled).unwrap_err(),
        D1Error::AeadAuthFailed
    );
    let mut reversioned = wrapped.clone();
    reversioned.version = 9;
    assert_eq!(
        card.recover(&reversioned, KeyPurpose::Stewardship)
            .unwrap_err(),
        D1Error::AeadAuthFailed
    );

    // Purpose and version survive serialization; unknown versions and purposes are rejected.
    let again = WrappedRecovery::from_bytes(&wrapped.to_bytes()).unwrap();
    assert_eq!(again, wrapped);
    assert_eq!(again.purpose, KeyPurpose::Stewardship);
    let mut bytes = wrapped.to_bytes();
    bytes[0] = 9;
    assert!(WrappedRecovery::from_bytes(&bytes).is_err());
    let mut bytes = wrapped.to_bytes();
    bytes[1] = 0xee;
    assert!(WrappedRecovery::from_bytes(&bytes).is_err());

    // A custom purpose round-trips and is distinct from the others.
    let (c2, w2) = RecoveryCard::create(k.as_bytes(), KeyPurpose::Custom(42)).unwrap();
    assert!(c2.recover(&w2, KeyPurpose::Custom(42)).is_ok());
    assert!(c2.recover(&w2, KeyPurpose::Custom(43)).is_err());
}

// ---------------------------------------------------------------- B1: disaster recovery ------------------------

#[test]
fn disaster_only_the_standalone_printed_qr_recovers_every_pre_disaster_block() {
    let realm = realm();
    let (venus, earth) = (secret(), secret());
    let (venus_signer, earth_signer) = (signer(), signer());
    let mut st = PartitionState::new(PartitionKind::HouseholdStewardship);
    st.enroll("venus", venus.clone()).unwrap();
    st.enroll("earth", earth.clone()).unwrap();
    let mut store = SecretStore::new(
        &st,
        writers(&[("venus", &venus_signer), ("earth", &earth_signer)]),
    );

    // Seal real secret blocks across two epochs, plus a large raw data block.
    let mut expected: Vec<([u8; 32], Vec<u8>)> = Vec::new();
    let mut put = |store: &mut SecretStore, st: &PartitionState, name: &str, value: &[u8]| {
        store
            .put(st, &realm, &venus_signer, "venus", name, value)
            .unwrap();
        expected.push((store.block(name).unwrap().content_hash(), value.to_vec()));
    };
    put(&mut store, &st, "wifi", b"hunter2");
    put(&mut store, &st, "bank", b"correct horse battery staple");
    assert_eq!(
        store
            .revoke_device(&mut st, "earth", &earth_signer.verifying_key())
            .unwrap(),
        2
    );
    put(&mut store, &st, "vault-pin", b"4921");
    put(&mut store, &st, "wifi", b"hunter3"); // epoch 2; the epoch-1 "hunter2" block is still stored
    let raw = vec![0xABu8; 100_000];
    let raw_block = st.seal(&realm, &raw).unwrap();
    expected.push((raw_block.content_hash(), raw));

    // The household prints ONE card.
    let (card, wrapped) = RecoveryCard::create_for_realm(&realm).unwrap();
    let printed = card.to_standalone_qr_payload(&wrapped).unwrap();
    assert!(printed.starts_with("benixos-recovery-full:v1:"));
    assert!(!printed.starts_with(QR_PREFIX));

    // Only ciphertext survives on disk.
    let persisted: Vec<Vec<u8>> = store
        .blocks()
        .map(|b| b.to_canonical_bytes())
        .chain(std::iter::once(raw_block.to_canonical_bytes()))
        .collect();
    assert_eq!(persisted.len(), 5);
    assert_eq!(expected.len(), 5);

    // DISASTER: every device, device secret, signer, partition state, store, escrow (there never was one) and the
    // in-memory realm are gone. Nothing is left but the printed QR string and the encrypted blocks.
    drop((store, st, venus, earth, venus_signer, earth_signer));
    drop((card, wrapped, realm));

    let recovered = RecoveryCard::recover_realm_from_standalone_qr(&printed).unwrap();
    let fresh = PartitionState::new(PartitionKind::HouseholdStewardship); // no devices, epoch 1
    for bytes in &persisted {
        let block = D1Block::from_canonical_bytes(bytes).unwrap();
        let pt = fresh.open_with_realm(&recovered, &block).unwrap();
        let (_, want) = expected
            .iter()
            .find(|(h, _)| *h == block.content_hash())
            .expect("every persisted block is one we sealed");
        assert_eq!(&*pt, want, "block at epoch {}", block.epoch_id);
    }
    // Both epochs were exercised.
    let epochs: std::collections::BTreeSet<u64> = persisted
        .iter()
        .map(|b| D1Block::from_canonical_bytes(b).unwrap().epoch_id)
        .collect();
    let want: std::collections::BTreeSet<u64> = [1, 2].into_iter().collect();
    assert_eq!(epochs, want);

    // The purpose is enforced on the standalone card too.
    assert!(matches!(
        RecoveryCard::recover_from_standalone_qr(&printed, KeyPurpose::Stewardship),
        Err(D1Error::PurposeMismatch { .. })
    ));
    assert!(RecoveryCard::recover_from_standalone_qr(&printed, KeyPurpose::Realm).is_ok());

    // Typos, truncation and the wrong card type are rejected, not silently mis-decoded.
    let mut chars: Vec<char> = printed.chars().collect();
    let i = chars.len() - 10;
    chars[i] = if chars[i] == 'A' { 'B' } else { 'A' };
    let typo: String = chars.into_iter().collect();
    assert!(RecoveryCard::recover_realm_from_standalone_qr(&typo).is_err());
    assert!(RecoveryCard::recover_realm_from_standalone_qr(&printed[..printed.len() - 4]).is_err());
    assert!(RecoveryCard::recover_realm_from_standalone_qr("benixos-recovery-full:v1:").is_err());
    let (split_card, _) = RecoveryCard::create_for_realm(&KRealm::generate().unwrap()).unwrap();
    assert!(
        RecoveryCard::recover_realm_from_standalone_qr(&split_card.to_qr_payload()).is_err(),
        "a split card is not a standalone card"
    );
    assert!(RecoveryCard::from_qr_payload(&printed).is_err());

    // A card can only embed its own wrapped blob.
    let (c1, _) = RecoveryCard::create_for_realm(&KRealm::generate().unwrap()).unwrap();
    let (_, w2) = RecoveryCard::create_for_realm(&KRealm::generate().unwrap()).unwrap();
    assert!(c1.to_standalone_qr_payload(&w2).is_err());
}

// ---------------------------------------------------------------- H3: revocation ties to authorship + epoch -----

struct Revocation {
    realm: KRealm,
    st: PartitionState,
    venus: DeviceWrapSecret,
    venus_signer: SigningKey,
    earth: DeviceWrapSecret,
    earth_signer: SigningKey,
    earth_k1: KEpoch,
    store: SecretStore,
}

fn revocation_env() -> Revocation {
    let (realm, mut st, venus, venus_signer) = secret_env();
    let (earth, earth_signer) = (secret(), signer());
    st.enroll("earth", earth.clone()).unwrap();
    let earth_k1 = st.epoch_key(&realm); // what the device legitimately holds at epoch 1
    let mut store = SecretStore::new(
        &st,
        writers(&[("venus", &venus_signer), ("earth", &earth_signer)]),
    );
    store
        .put(&st, &realm, &venus_signer, "venus", "wifi", b"legit")
        .unwrap();
    Revocation {
        realm,
        st,
        venus,
        venus_signer,
        earth,
        earth_signer,
        earth_k1,
        store,
    }
}

#[test]
fn epoch_floor_alone_stops_a_revoked_device_forging_an_old_epoch_head() {
    // Layer 1: only the partition epoch rotated; the device's signing key is still on the allowlist.
    let Revocation {
        realm,
        mut st,
        venus,
        venus_signer,
        earth,
        earth_signer,
        earth_k1,
        mut store,
    } = revocation_env();
    let pid = st.id();
    let old_head = store.cas().head(&pid, "secret/wifi").unwrap();
    assert_eq!(st.minimum_write_epoch(), 1);
    assert_eq!(st.revoke_device("earth").unwrap(), 2);
    assert_eq!(st.minimum_write_epoch(), 2);

    // The revoked device still has K_epoch(1) and its own secret, so it can seal a perfectly valid epoch-1 block...
    let forged = D1Block::seal(&pid, 1, &earth_k1, b"EVIL", &[("earth", &earth)]).unwrap();
    assert_eq!(&*forged.open(&earth_k1, "earth", &earth).unwrap(), b"EVIL");
    let forged_update = CasUpdate::sign(
        &earth_signer,
        "earth",
        &pid,
        "secret/wifi",
        2,
        Some(old_head.record_hash),
        forged.content_hash(),
    );
    // ...but cannot install it as a new head.
    assert_eq!(
        store.apply(&st, forged_update, forged.clone()).unwrap_err(),
        D1Error::EpochBelowMinimum {
            epoch: 1,
            minimum: 2
        }
    );
    assert_eq!(store.cas().head(&pid, "secret/wifi"), Some(old_head));
    assert!(store
        .blocks()
        .all(|b| b.content_hash() != forged.content_hash()));

    // Legitimate writes continue at the new epoch, and the pre-revocation block is still readable.
    assert_eq!(
        &*store.get(&st, &realm, "wifi", "venus", &venus).unwrap(),
        b"legit"
    );
    store
        .put(&st, &realm, &venus_signer, "venus", "wifi", b"rotated")
        .unwrap();
    assert_eq!(store.block("wifi").unwrap().epoch_id, 2);
    assert_eq!(store.minimum_write_epoch(), 2);
}

#[test]
fn revoking_via_the_store_also_removes_the_signing_key() {
    // Layer 2: SecretStore::revoke_device advances the epoch AND strips the writer.
    let Revocation {
        realm,
        mut st,
        venus: _,
        venus_signer,
        earth,
        earth_signer,
        earth_k1,
        mut store,
    } = revocation_env();
    let pid = st.id();
    let st_before = st.clone(); // a replica that has not heard about the revocation
    let old_head = store.cas().head(&pid, "secret/wifi").unwrap();
    let old_block = store.block("wifi").unwrap().clone();

    assert!(store
        .cas()
        .is_authorized("earth", &earth_signer.verifying_key().to_bytes()));
    assert_eq!(
        store
            .revoke_device(&mut st, "earth", &earth_signer.verifying_key())
            .unwrap(),
        2
    );
    assert!(!store
        .cas()
        .is_authorized("earth", &earth_signer.verifying_key().to_bytes()));
    assert_eq!(st.epoch_id(), 2);
    assert_eq!(store.minimum_write_epoch(), 2);
    // A second revocation of the same device fails and changes nothing.
    assert_eq!(
        store
            .revoke_device(&mut st, "earth", &earth_signer.verifying_key())
            .unwrap_err(),
        D1Error::KeyMissing("earth".into())
    );
    assert_eq!(st.epoch_id(), 2);

    // Forged old-epoch block, signed by the revoked key.
    let forged = D1Block::seal(&pid, 1, &earth_k1, b"EVIL", &[("earth", &earth)]).unwrap();
    let forged_update = CasUpdate::sign(
        &earth_signer,
        "earth",
        &pid,
        "secret/wifi",
        2,
        Some(old_head.record_hash),
        forged.content_hash(),
    );
    assert!(matches!(
        store.apply(&st, forged_update.clone(), forged),
        Err(D1Error::EpochBelowMinimum { .. })
    ));
    // Even a block that clears the epoch floor is refused: the writer is no longer authorized.
    let current = D1Block::seal(
        &pid,
        2,
        &derive_epoch_key(&KRealm::generate().unwrap(), &pid, 2),
        b"EVIL2",
        &[("earth", &earth)],
    )
    .unwrap();
    let current_update = CasUpdate::sign(
        &earth_signer,
        "earth",
        &pid,
        "secret/wifi",
        2,
        Some(old_head.record_hash),
        current.content_hash(),
    );
    assert!(matches!(
        store.apply(&st, current_update, current),
        Err(D1Error::UnauthorizedWriter(_))
    ));

    // Replication path: a replica still on the old epoch accepts the forged write, but this store will not ingest
    // it through `sync_from` because the signer is no longer on its allowlist.
    let mut evil = SecretStore::new(&st_before, writers(&[("earth", &earth_signer)]));
    let evil_block = D1Block::seal(&pid, 1, &earth_k1, b"EVIL3", &[("earth", &earth)]).unwrap();
    let evil_update = CasUpdate::sign(
        &earth_signer,
        "earth",
        &pid,
        "secret/evil",
        1,
        None,
        evil_block.content_hash(),
    );
    evil.apply(&st_before, evil_update, evil_block).unwrap();
    let results = store.sync_from(&evil);
    assert!(matches!(
        results.as_slice(),
        [Err(D1Error::UnauthorizedWriter(_))]
    ));
    assert_eq!(store.names(), ["wifi"]);
    assert_eq!(store.cas().head(&pid, "secret/wifi"), Some(old_head));

    // Reads of the pre-revocation block still work (epoch 1 key derived from the realm), and so does the realm path.
    assert_eq!(&*st.open_with_realm(&realm, &old_block).unwrap(), b"legit");
    assert_eq!(old_block.epoch_id, 1);
    store
        .put(&st, &realm, &venus_signer, "venus", "wifi", b"rotated")
        .unwrap();
    assert_eq!(store.block("wifi").unwrap().epoch_id, 2);
}

// ---------------------------------------------------------------- M6: bundle partition check --------------------

#[test]
fn import_rejects_a_block_from_another_partition() {
    let realm = realm();
    let (dev_a, dev_b) = (secret(), secret());
    let mut mine = private_state();
    mine.enroll("venus", dev_a).unwrap();
    let mut eve = PartitionState::new(PartitionKind::person_private("eve").unwrap());
    eve.enroll("venus", dev_b).unwrap();
    let mine_block = mine.seal(&realm, b"mine").unwrap();
    let eve_block = eve.seal(&realm, b"eve's").unwrap();

    let (mut bundle, key) = export_partition_bundle(&mine, &realm, &[mine_block]).unwrap();
    assert!(import_partition_bundle(&bundle, &key).is_ok());
    bundle.blocks.push(eve_block);
    assert!(matches!(
        import_partition_bundle(&bundle, &key),
        Err(D1Error::InvalidPartition(_))
    ));
}
