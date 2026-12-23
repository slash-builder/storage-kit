//! End-to-end tests of D-1 encrypted blocks, epoch revocation, partition export and the Recovery Card. (The signed CAS
//! records, the writer lists and the head rule have their own test files.)

use storage_kit::d1::block::MAX_DEVICES;
use storage_kit::d1::*;

mod common;
use common::{deliver, realm, state, Steward};

fn private_state(realm: &KRealm) -> PartitionState {
    common::state(realm, PartitionKind::person_private("person-a").unwrap())
}

// ---------------------------------------------------------------- D-1 block ------------------------------------

type Tamper = Box<dyn Fn(&mut D1Block)>;

#[test]
fn block_roundtrip_canonical_bytes_and_hash() {
    let steward = Steward::new();
    let mut st = private_state(&steward.realm);
    let device_a = steward.onboard(&mut st, "device-a");
    let block = st.seal(&steward.realm, b"hello d1").unwrap();
    assert_eq!(block.version, 4);
    // Padded: the stored length is the 256-byte bucket plus the tag, not the plaintext length.
    assert_eq!(block.ciphertext.len(), 256 + 16);
    assert_eq!(&*device_a.open(&block).unwrap(), b"hello d1");

    let bytes = block.to_canonical_bytes();
    let parsed = D1Block::from_canonical_bytes(&bytes).unwrap();
    assert_eq!(parsed, block);
    assert_eq!(parsed.content_hash(), block.content_hash());
    assert_eq!(block.content_hash(), *blake3::hash(&bytes).as_bytes());

    // Randomized nonces: same plaintext, different ciphertext and address.
    let again = st.seal(&steward.realm, b"hello d1").unwrap();
    assert_ne!(again.content_hash(), block.content_hash());
}

#[test]
fn wrong_epoch_key_fails_aead() {
    let realm = realm();
    let st = private_state(&realm);
    let block = st.seal(&realm, b"x").unwrap();
    let good = derive_epoch_key_for_tag(&realm, st.tag(), block.epoch_id);
    assert_eq!(&*block.open(&good).unwrap(), b"x");
    // Wrong epoch, wrong realm, wrong partition: all fail.
    let wrong = derive_epoch_key_for_tag(&realm, st.tag(), block.epoch_id + 1);
    assert_eq!(block.open(&wrong).unwrap_err(), D1Error::AeadAuthFailed);
    let other_realm =
        derive_epoch_key_for_tag(&KRealm::generate().unwrap(), st.tag(), block.epoch_id);
    assert_eq!(
        block.open(&other_realm).unwrap_err(),
        D1Error::AeadAuthFailed
    );
    let eve = state(&realm, PartitionKind::person_private("eve").unwrap());
    let other_partition = derive_epoch_key_for_tag(&realm, eve.tag(), block.epoch_id);
    assert_eq!(
        block.open(&other_partition).unwrap_err(),
        D1Error::AeadAuthFailed
    );
}

#[test]
fn tampering_with_header_aad_or_ciphertext_fails_aead() {
    let realm = realm();
    let st = private_state(&realm);
    let block = st.seal(&realm, b"payload").unwrap();
    let k = st.epoch_key(&realm);
    assert!(block.open(&k).is_ok());
    let eve_tag = state(&realm, PartitionKind::person_private("eve").unwrap());

    let tampers: Vec<(&str, Tamper)> = vec![
        ("epoch", Box::new(|t| t.epoch_id += 1)),
        (
            "tag (one bit)",
            Box::new(|t| {
                let mut b = *t.tag.as_bytes();
                b[0] ^= 1;
                t.tag = PartitionTag::from_bytes(b);
            }),
        ),
        (
            "tag (another partition's)",
            Box::new(move |t| t.tag = *eve_tag.tag()),
        ),
        ("nonce", Box::new(|t| t.nonce[0] ^= 1)),
        ("tag", Box::new(|t| *t.ciphertext.last_mut().unwrap() ^= 1)),
        ("ciphertext", Box::new(|t| t.ciphertext[0] ^= 1)),
        (
            "wrapped key",
            Box::new(|t| t.realm_wrap.wrapped_dek[0] ^= 1),
        ),
        ("wrap nonce", Box::new(|t| t.realm_wrap.nonce[0] ^= 1)),
    ];
    for (what, tamper) in tampers {
        let mut t = block.clone();
        tamper(&mut t);
        assert_eq!(
            t.open(&k).unwrap_err(),
            D1Error::AeadAuthFailed,
            "tampered {what} (epoch key)"
        );
        // The disaster-recovery path authenticates everything too (it re-derives the key from the tampered header).
        assert_eq!(
            t.open_with_realm(&realm).unwrap_err(),
            D1Error::AeadAuthFailed,
            "tampered {what} (realm)"
        );
    }
    assert!(block.open_with_realm(&realm).is_ok());
    assert_eq!(
        block
            .open_with_realm(&KRealm::generate().unwrap())
            .unwrap_err(),
        D1Error::AeadAuthFailed
    );
}

#[test]
fn canonical_parser_is_strict_and_bounded() {
    let realm = realm();
    let st = private_state(&realm);
    let bytes = st.seal(&realm, b"p").unwrap().to_canonical_bytes();

    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(D1Block::from_canonical_bytes(&trailing).is_err());
    assert!(D1Block::from_canonical_bytes(&bytes[..bytes.len() - 1]).is_err());
    assert!(D1Block::from_canonical_bytes(&[]).is_err());
    let mut bad_magic = bytes.clone();
    bad_magic[0] ^= 1;
    assert!(D1Block::from_canonical_bytes(&bad_magic).is_err());
    // The magic of another version is refused, not mis-parsed (the full downgrade matrix is in tests/d1_block_v4.rs).
    let magic = b"benixos-d1-block-v4\0";
    assert!(bytes.starts_with(magic));
    for old in *b"23" {
        let mut v = bytes.clone();
        v[magic.len() - 2] = old;
        assert!(D1Block::from_canonical_bytes(&v).is_err());
    }
    assert!(D1Block::from_canonical_bytes(&bytes).is_ok());
}

#[test]
fn device_count_is_bounded() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let public = || DeviceSealKey::generate().unwrap().public();
    for i in 0..MAX_DEVICES {
        steward.enrol(&mut st, &format!("d{i}"), public()).unwrap();
    }
    assert_eq!(
        steward
            .enrol(&mut st, "one-too-many", public())
            .unwrap_err(),
        D1Error::TooManyDevices(MAX_DEVICES)
    );
    // Re-enrolling an existing id (a new public key) is not "one more device".
    steward.re_enrol(&mut st, "d0", public()).unwrap();
}

#[test]
fn key_types_are_redacted_in_debug() {
    let k = KRealm::generate().unwrap();
    assert_eq!(format!("{k:?}"), "KRealm([redacted])");
}

// ---------------------------------------------------------------- partitions -------------------------------------

#[test]
fn partition_ids_and_slug_validation() {
    assert_eq!(
        PartitionKind::person_private("person-a").unwrap().id(),
        "person:person-a/private"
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
        "person:person-a/private",
        "household/media",
        "household/stewardship",
    ] {
        assert_eq!(PartitionKind::parse(id).unwrap().id(), id);
    }
    let long = "a".repeat(65);
    for bad in [
        "",
        "Pa",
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
    assert!(PartitionKind::parse("person:person-a").is_err());
    assert!(PartitionKind::parse("other/x").is_err());
}

#[test]
fn partition_keys_are_independent() {
    let r = realm();
    let tag = |id: &str| derive_partition_tag(&r, &PartitionKind::parse(id).unwrap()).unwrap();
    let (person_a, media) = (tag("person:person-a/private"), tag("household/media"));
    let a = derive_epoch_key_for_tag(&r, &person_a, 1);
    assert_eq!(
        a.as_bytes(),
        derive_epoch_key_for_tag(&r, &person_a, 1).as_bytes()
    );
    assert_ne!(
        a.as_bytes(),
        derive_epoch_key_for_tag(&r, &person_a, 2).as_bytes()
    );
    assert_ne!(
        a.as_bytes(),
        derive_epoch_key_for_tag(&r, &media, 1).as_bytes()
    );
}

#[test]
fn person_private_exports_cleanly_and_household_is_not_detachable() {
    let steward = Steward::new();
    let realm = &steward.realm;
    let (mut mine, mut shared, stew) = (
        private_state(realm),
        state(realm, PartitionKind::household_shared("media").unwrap()),
        state(realm, PartitionKind::HouseholdStewardship),
    );
    let b1 = mine.seal(realm, b"diary 1").unwrap();
    steward
        .enrol(
            &mut mine,
            "phone",
            DeviceSealKey::generate().unwrap().public(),
        )
        .unwrap();
    let b2 = mine.seal(realm, b"diary 2").unwrap();
    let household_block = shared.seal(realm, b"family photos").unwrap();
    let device_a = steward.onboard(&mut shared, "device-a");

    let (bundle, bundle_key) =
        export_partition_bundle(&mine, realm, &[b1.clone(), b2.clone()]).unwrap();
    assert_eq!(bundle.partition, "person:person-a/private");
    assert!(bundle.blocks.iter().all(|b| b.tag == *mine.tag()));

    // The departing member opens the bundle with the bundle key alone: no device key, no realm key.
    let imported = import_partition_bundle(&bundle, &bundle_key).unwrap();
    assert_eq!(&*imported.open(0).unwrap(), b"diary 1");
    assert_eq!(&*imported.open(1).unwrap(), b"diary 2");
    assert!(imported.open(2).is_err());
    let wrong_key = BundleKey::from_bytes(random_bytes32().unwrap());
    assert_eq!(
        import_partition_bundle(&bundle, &wrong_key).err(),
        Some(D1Error::AeadAuthFailed)
    );

    // Detaching changes nothing in household/*.
    assert_eq!(&*device_a.open(&household_block).unwrap(), b"family photos");
    assert_eq!(
        &*shared.open_with_realm(realm, &household_block).unwrap(),
        b"family photos"
    );
    // The household partitions cannot be exported, and a stray household block cannot ride along.
    assert!(matches!(
        export_partition_bundle(&shared, realm, std::slice::from_ref(&household_block)),
        Err(D1Error::NotDetachable(_))
    ));
    assert!(matches!(
        export_partition_bundle(&stew, realm, &[]),
        Err(D1Error::NotDetachable(_))
    ));
    assert!(matches!(
        export_partition_bundle(&mine, realm, &[b1, household_block]),
        Err(D1Error::InvalidPartition(_))
    ));
}

// ---------------------------------------------------------------- Recovery ---------------------------------------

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
    let old_state = private_state(&realm);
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
    assert_eq!(held[0], wrapped.to_bytes());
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
    let fresh = private_state(&restored);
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
fn a_custom_purpose_survives_serialization_and_is_enforced() {
    let k = realm();
    let (card, wrapped) = RecoveryCard::create(k.as_bytes(), KeyPurpose::Custom(7)).unwrap();
    assert_eq!(wrapped.purpose, KeyPurpose::Custom(7));
    let again = WrappedRecovery::from_bytes(&wrapped.to_bytes()).unwrap();
    assert_eq!(again, wrapped);
    assert_eq!(
        &*card.recover(&again, KeyPurpose::Custom(7)).unwrap(),
        k.as_bytes()
    );
    assert!(matches!(
        card.recover(&again, KeyPurpose::Custom(8)),
        Err(D1Error::PurposeMismatch { .. })
    ));
}

#[test]
fn stewardship_key_can_have_its_own_card() {
    let realm = realm();
    let st = state(&realm, PartitionKind::HouseholdStewardship);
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

// ---------------------------------------------------------------- disaster recovery ------------------------------

#[test]
fn disaster_only_the_standalone_printed_qr_recovers_every_pre_disaster_block() {
    let steward = Steward::new();
    let mut st = steward.stewardship();
    let mut device_a = steward.onboard(&mut st, "device-a");
    let device_b = steward.onboard(&mut st, "device-b");
    let mut blocks: Vec<D1Block> = Vec::new();

    // Seal real blocks across two epochs, plus a large raw data block.
    let mut expected: Vec<([u8; 32], Vec<u8>)> = Vec::new();
    let mut put = |st: &PartitionState, device_a: &DeviceKeyring, value: &[u8]| {
        let block = device_a.seal(&st.id(), st.epoch_id(), value).unwrap();
        expected.push((block.content_hash(), value.to_vec()));
        blocks.push(block);
    };
    put(&st, &device_a, b"hunter2");
    put(&st, &device_a, b"correct horse battery staple");
    let rot = st
        .revoke_device(&steward.realm, &steward.key, 1, "device-b")
        .unwrap();
    assert_eq!(rot.epoch_id, 2);
    assert_eq!(deliver(&mut device_a, &rot), 1);
    put(&st, &device_a, b"4921");
    put(&st, &device_a, b"hunter3"); // epoch 2; the epoch-1 block is still stored
    let raw = vec![0xABu8; 100_000];
    let raw_block = st.seal(&steward.realm, &raw).unwrap();
    expected.push((raw_block.content_hash(), raw));

    // The household prints ONE card.
    let (card, wrapped) = RecoveryCard::create_for_realm(&steward.realm).unwrap();
    let printed = card.to_standalone_qr_payload(&wrapped).unwrap();
    assert!(printed.starts_with("benixos-recovery-full:v1:"));
    assert!(!printed.starts_with(QR_PREFIX));

    // Only ciphertext survives on disk.
    let persisted: Vec<Vec<u8>> = blocks
        .iter()
        .map(|b| b.to_canonical_bytes())
        .chain(std::iter::once(raw_block.to_canonical_bytes()))
        .collect();
    assert_eq!(persisted.len(), 5);
    assert_eq!(expected.len(), 5);

    // DISASTER: every device, device key, signer, partition state, store, escrow (there never was one) and the
    // in-memory realm are gone. Nothing is left but the printed QR string and the encrypted blocks.
    drop((blocks, st, device_a, device_b));
    drop((card, wrapped, steward));

    let recovered = RecoveryCard::recover_realm_from_standalone_qr(&printed).unwrap();
    let fresh = state(&recovered, PartitionKind::HouseholdStewardship); // no devices, epoch 1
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
    assert!(matches!(
        RecoveryCard::recover_realm_from_standalone_qr(&typo),
        Err(D1Error::BadRecoveryCode(m)) if m.contains("check digits")
    ));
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

// ---------------------------------------------------------------- bundle partition check ----------------------------

#[test]
fn import_rejects_a_block_from_another_partition() {
    let realm = realm();
    let mine = private_state(&realm);
    let eve = state(&realm, PartitionKind::person_private("eve").unwrap());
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
