//! The sealed-partition gate on the storage engine: a sealed partition's id is its D-1 tag, only a block of that tag is
//! stored in it, and a person partition and the stewardship partition are never plaintext. One test for each row of the
//! gate: `create`, `open` and `copy_partition_record` (which read the record), `put` and `put_raw`, and the manifests.
#![cfg(feature = "engine")]

use storage_kit::d1::{D1Block, KEpoch, PartitionTag};
use storage_kit::packfile::{Codec, EntryMeta};
use storage_kit::{
    copy_partition_record, EncryptionMode, Hash, ImmutableStore, PartitionId, PartitionKey,
    PartitionRecord, PartitionSpec, PartitionStore, RetentionClass, StorageError, Subject,
    SubjectKind, FORMAT_VERSION,
};

fn tag(n: u8) -> PartitionTag {
    PartitionTag::from_bytes([n; 16])
}

fn subject(kind: SubjectKind, id: &str) -> Subject {
    Subject {
        kind,
        id: id.to_string(),
    }
}

fn spec(subject: Subject, mode: EncryptionMode) -> PartitionSpec {
    PartitionSpec {
        subject,
        retention_class: RetentionClass::Standard,
        encryption_mode: mode,
        label: None,
    }
}

/// A block of the partition `id`.
fn block(id: PartitionId, plain: &[u8]) -> Vec<u8> {
    let key = KEpoch::generate().unwrap();
    D1Block::seal(&id.as_tag(), 1, &key, plain)
        .unwrap()
        .to_canonical_bytes()
}

/// A `partition.json` for `id` written by hand, as a copy or a restore would leave it.
fn write_record(root: &std::path::Path, id: PartitionId, mode: EncryptionMode) {
    let record = PartitionRecord {
        format_version: FORMAT_VERSION,
        partition_id: id.to_hex(),
        encryption_mode: mode,
        retention_class: RetentionClass::Standard,
        key: PartitionKey {
            current_epoch: 0,
            kek_ref: None,
            kek_scheme: None,
        },
        created_at: "2026-12-22T00:00:00Z".to_string(),
    };
    let dir = root.join(id.to_hex());
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("partition.json"),
        serde_json::to_string(&record).unwrap(),
    )
    .unwrap();
}

fn entries(root: &std::path::Path) -> usize {
    std::fs::read_dir(root).unwrap().count()
}

#[test]
fn a_sealed_partition_is_created_at_its_tag_and_never_at_the_unkeyed_id_of_its_subject() {
    let dir = tempfile::tempdir().unwrap();
    let cases = [
        (
            subject(SubjectKind::Person, "acct"),
            PartitionId::for_person("acct"),
        ),
        (
            subject(SubjectKind::Household, "home"),
            PartitionId::for_household("home"),
        ),
        (
            subject(SubjectKind::Service, "svc"),
            PartitionId::for_service("svc"),
        ),
        (
            Subject::household_stewardship(),
            PartitionId::derive("household:stewardship"),
        ),
    ];
    for (subject, unkeyed) in cases {
        // The id that anyone can compute from the subject is refused for a sealed partition, and nothing is left behind.
        let sealed = spec(subject.clone(), EncryptionMode::SealedRequired);
        let err = PartitionStore::create_sealed(dir.path(), &unkeyed.as_tag(), sealed.clone())
            .err()
            .expect("refused");
        assert!(matches!(err, StorageError::PartitionBoundary(_)), "{err}");
        assert_eq!(entries(dir.path()), 0);
        // `create` makes no sealed partition at any id, the unkeyed one or a tag; and `create_sealed` makes no plaintext one.
        for id in [unkeyed, PartitionId::from_tag(&tag(8))] {
            let err = PartitionStore::create(dir.path(), id, sealed.clone())
                .err()
                .expect("refused");
            assert!(matches!(err, StorageError::PartitionBoundary(_)), "{err}");
        }
        let mut plain = sealed.clone();
        plain.encryption_mode = EncryptionMode::Plaintext;
        let err = PartitionStore::create_sealed(dir.path(), &tag(8), plain)
            .err()
            .expect("refused");
        assert!(matches!(err, StorageError::PartitionBoundary(_)), "{err}");
        assert_eq!(entries(dir.path()), 0);
    }
    // At a tag it is created, whatever the subject, and the local binding marks the id as a sealed tag.
    let id = PartitionId::from_tag(&tag(9));
    assert_eq!(id.as_tag(), tag(9));
    assert_eq!(id.as_bytes(), tag(9).as_bytes());
    let store = PartitionStore::create_sealed(
        dir.path(),
        &id.as_tag(),
        spec(
            subject(SubjectKind::Person, "acct"),
            EncryptionMode::SealedRequired,
        ),
    )
    .unwrap();
    assert_eq!(store.encryption_mode(), EncryptionMode::SealedRequired);
    let bindings = std::fs::read_to_string(dir.path().join("partitions.local.json")).unwrap();
    assert!(bindings.contains("\"sealed\": true"), "{bindings}");
    // A plaintext partition keeps the unkeyed id and its derivation check.
    let hh = PartitionId::for_household("plain-home");
    PartitionStore::create(
        dir.path(),
        hh,
        spec(
            subject(SubjectKind::Household, "plain-home"),
            EncryptionMode::Plaintext,
        ),
    )
    .unwrap();
    let wrong = PartitionStore::create(
        dir.path(),
        PartitionId::for_household("another"),
        spec(
            subject(SubjectKind::Household, "plain-home"),
            EncryptionMode::Plaintext,
        ),
    );
    assert!(matches!(wrong, Err(StorageError::PartitionBoundary(_))));
}

#[test]
fn a_person_partition_and_the_stewardship_partition_cannot_be_created_plaintext() {
    let dir = tempfile::tempdir().unwrap();
    for (subject, id) in [
        (
            subject(SubjectKind::Person, "acct"),
            PartitionId::for_person("acct"),
        ),
        (
            Subject::household_stewardship(),
            PartitionId::derive("household:stewardship"),
        ),
    ] {
        let err = PartitionStore::create(dir.path(), id, spec(subject, EncryptionMode::Plaintext))
            .err()
            .expect("refused");
        assert!(matches!(err, StorageError::PlaintextRefused(_)), "{err}");
        assert_eq!(entries(dir.path()), 0);
    }
    // The stewardship subject is the one reserved household id; other households are not it.
    assert!(Subject::household_stewardship().is_stewardship());
    assert!(!subject(SubjectKind::Household, "stewardship-2").is_stewardship());
    assert!(!subject(SubjectKind::Service, "stewardship").is_stewardship());
    PartitionStore::create(
        dir.path(),
        PartitionId::for_household("stewardship-2"),
        spec(
            subject(SubjectKind::Household, "stewardship-2"),
            EncryptionMode::Plaintext,
        ),
    )
    .unwrap();
    // Sealed, the stewardship partition is created at its tag.
    PartitionStore::create_sealed(
        dir.path(),
        &tag(3),
        spec(
            Subject::household_stewardship(),
            EncryptionMode::SealedRequired,
        ),
    )
    .unwrap();
}

#[test]
fn a_plaintext_record_at_a_known_sealed_tag_is_refused_by_create_open_and_copy() {
    let dir = tempfile::tempdir().unwrap();
    let id = PartitionId::from_tag(&tag(5));
    let family = subject(SubjectKind::Household, "family");
    // Nothing is known of the id yet: a plaintext record there is not recognised (the residual case).
    write_record(dir.path(), id, EncryptionMode::Plaintext);
    assert!(PartitionStore::open(dir.path(), id).is_ok());
    // A replica that has learned the tag from a grant refuses it, whatever the subject is.
    let replica = tempfile::tempdir().unwrap();
    PartitionStore::bind_sealed_tag(replica.path(), id, &family, &None).unwrap();
    PartitionStore::bind_sealed_tag(replica.path(), id, &family, &None).unwrap();
    // `create` of a plaintext partition at that id is refused, and leaves nothing but the binding.
    let err = PartitionStore::create(
        replica.path(),
        id,
        spec(family.clone(), EncryptionMode::Plaintext),
    )
    .err()
    .expect("refused");
    assert!(matches!(err, StorageError::PlaintextRefused(_)), "{err}");
    assert!(!replica.path().join(id.to_hex()).exists());
    // A plaintext record that arrives there is refused on open, and by a copy into this replica.
    write_record(replica.path(), id, EncryptionMode::Plaintext);
    let err = PartitionStore::open(replica.path(), id)
        .err()
        .expect("refused");
    assert!(matches!(err, StorageError::PlaintextRefused(_)), "{err}");
    let other = tempfile::tempdir().unwrap();
    let err = copy_partition_record(replica.path(), other.path(), id).unwrap_err();
    assert!(matches!(err, StorageError::PlaintextRefused(_)), "{err}");
    assert!(!other.path().join(id.to_hex()).exists());
    // A sealed record there opens.
    write_record(replica.path(), id, EncryptionMode::SealedRequired);
    assert!(PartitionStore::open(replica.path(), id).is_ok());
    // Binding is refused over a plaintext record that is already there.
    let plain_id = PartitionId::from_tag(&tag(6));
    write_record(dir.path(), plain_id, EncryptionMode::Plaintext);
    let err = PartitionStore::bind_sealed_tag(dir.path(), plain_id, &family, &None).unwrap_err();
    assert!(matches!(err, StorageError::PlaintextRefused(_)), "{err}");
}

#[test]
fn a_sealed_partition_stores_only_blocks_of_its_own_tag() {
    let dir = tempfile::tempdir().unwrap();
    let id = PartitionId::from_tag(&tag(1));
    let mut store = PartitionStore::create_sealed(
        dir.path(),
        &id.as_tag(),
        spec(
            subject(SubjectKind::Person, "acct"),
            EncryptionMode::SealedRequired,
        ),
    )
    .unwrap();
    let own = block(id, b"mine");
    let foreign = block(PartitionId::from_tag(&tag(2)), b"theirs");
    // `put`: its own block is stored; plaintext and another partition's block are refused, and nothing is stored.
    let h = store.put(&own).unwrap();
    assert_eq!(h, Hash::of(&own));
    assert!(matches!(
        store.put(b"plaintext"),
        Err(StorageError::PlaintextRefused(_))
    ));
    assert!(matches!(
        store.put(&foreign),
        Err(StorageError::PartitionBoundary(_))
    ));
    assert_eq!(store.all_hashes(), vec![h]);
    // A block whose tag differs in one bit is another partition's.
    let mut t = *tag(1).as_bytes();
    t[0] ^= 0x80;
    let flipped = block(PartitionId::from_tag(&PartitionTag::from_bytes(t)), b"x");
    assert!(matches!(
        store.put(&flipped),
        Err(StorageError::PartitionBoundary(_))
    ));
    // `put_raw`, the byte-exact relocation, is gated the same way.
    let meta = |bytes: &[u8]| EntryMeta {
        hash: Hash::of(bytes),
        codec: Codec::Raw,
        flags: 0,
        key_epoch: 0,
        uncompressed_len: bytes.len() as u64,
        stored_len: bytes.len() as u64,
    };
    assert!(matches!(
        store.put_raw(meta(&foreign), &foreign),
        Err(StorageError::PartitionBoundary(_))
    ));
    assert!(matches!(
        store.put_raw(meta(b"plain"), b"plain"),
        Err(StorageError::PlaintextRefused(_))
    ));
    let second = block(id, b"second");
    assert_eq!(
        store.put_raw(meta(&second), &second).unwrap(),
        Hash::of(&second)
    );
    assert_eq!(store.all_hashes().len(), 2);
    // The gate is the record's: it holds after a reopen.
    let mut again = PartitionStore::open(dir.path(), id).unwrap();
    assert!(again.put(&foreign).is_err());
    assert!(again.put(&block(id, b"third")).is_ok());
}

#[test]
fn the_manifests_of_a_sealed_partition_are_sealed_blocks_of_its_own_tag() {
    let dir = tempfile::tempdir().unwrap();
    let id = PartitionId::from_tag(&tag(1));
    let store = PartitionStore::create_sealed(
        dir.path(),
        &id.as_tag(),
        spec(
            subject(SubjectKind::Person, "acct"),
            EncryptionMode::SealedRequired,
        ),
    )
    .unwrap();
    // Plaintext manifests are refused on a sealed partition; sealed ones must be its own blocks.
    assert!(matches!(
        store.write_manifest("m", "{}"),
        Err(StorageError::PlaintextRefused(_))
    ));
    assert!(matches!(
        store.write_sealed_manifest("m", b"{}"),
        Err(StorageError::PlaintextRefused(_))
    ));
    let foreign = block(PartitionId::from_tag(&tag(2)), b"roots");
    assert!(matches!(
        store.write_sealed_manifest("m", &foreign),
        Err(StorageError::PartitionBoundary(_))
    ));
    assert!(!store.manifests_dir().join("m.d1block").exists());
    let path = store
        .write_sealed_manifest("m", &block(id, b"roots"))
        .unwrap();
    assert!(path.is_file());
    // The roots of a sealed partition cannot be listed: a collector fails closed.
    assert!(matches!(
        store.list_manifests(),
        Err(StorageError::PartitionBoundary(_))
    ));
    // A plaintext partition has no sealed manifests.
    let hh = PartitionId::for_household("plain");
    let plain = PartitionStore::create(
        dir.path(),
        hh,
        spec(
            subject(SubjectKind::Household, "plain"),
            EncryptionMode::Plaintext,
        ),
    )
    .unwrap();
    assert!(matches!(
        plain.write_sealed_manifest("m", &block(hh, b"roots")),
        Err(StorageError::PartitionBoundary(_))
    ));
    plain.write_manifest("m", "{}").unwrap();
}

#[test]
fn a_subject_with_no_id_makes_no_partition_sealed_or_plaintext() {
    let dir = tempfile::tempdir().unwrap();
    // An id that is empty, only white space, or holds a control character names no one.
    for (kind, id) in [
        SubjectKind::Person,
        SubjectKind::Household,
        SubjectKind::Service,
    ]
    .into_iter()
    .flat_map(|k| {
        [
            "",
            " ",
            "\t\n",
            "\u{a0}",
            "a\nb",
            "a\u{0}",
            "\u{7f}x",
            "a\u{200b}b",
            "\u{feff}",
            "a\u{202e}b",
            "a\u{ad}",
            "a\u{e0041}",
        ]
        .into_iter()
        .map(move |id| (k, id))
    }) {
        let empty = subject(kind, id);
        let err = PartitionStore::create_sealed(
            dir.path(),
            &tag(5),
            spec(empty.clone(), EncryptionMode::SealedRequired),
        )
        .err()
        .expect("refused");
        assert!(matches!(err, StorageError::InvalidAddress(_)), "{err}");
        if kind != SubjectKind::Person {
            let err = PartitionStore::create(
                dir.path(),
                PartitionId::derive(&format!("{kind:?}:").to_lowercase()),
                spec(empty, EncryptionMode::Plaintext),
            )
            .err()
            .expect("refused");
            assert!(matches!(err, StorageError::InvalidAddress(_)), "{err}");
        }
    }
    assert_eq!(entries(dir.path()), 0);
}
