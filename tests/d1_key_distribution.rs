//! D-1 key distribution (Option B): devices hold epoch keys only, the steward holds the realm key.
//!
//! Every removed device here is given **everything the real API would give it**, and no subset: its own seal key, every
//! grant it was legitimately sent, the steward's public key, and every public artefact (all grants for other devices, all
//! blocks, the partition state). A test that hands a device only some of its holdings could pass for the wrong reason.
//!
//! Needs the `test-support` feature: it builds grants by hand (`EpochGrant::issue_for_tests`), as no public constructor can.
#![cfg(feature = "test-support")]

mod common;

use common::{certified, contains, deliver, signer, Steward, LEDGER};
use storage_kit::d1::*;

type Tamper = Box<dyn Fn(&mut EpochGrant)>;

#[test]
fn revoked_device_holding_everything_it_received_cannot_read_a_later_epoch() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let mut device_a = steward.onboard(&mut st, "device-a");
    let mut device_b = steward.adversary(&mut st, "device-b");
    let pid = st.id();

    let old = device_a.seal(&pid, 1, b"old secret").unwrap();
    assert_eq!(&*device_b.ring.open(&old).unwrap(), b"old secret");

    // Everything the device has legitimately been sent before revocation, as the raw key too.
    let device_b_k1 = st
        .grant_epoch(&steward.realm, &steward.key, 1, "device-b", 1)
        .unwrap()
        .open(&steward.certs(), &device_b.seal_key)
        .unwrap()
        .expect("addressed to device-b")
        .key;

    let rot = st
        .revoke_device(&steward.realm, &steward.key, 1, "device-b")
        .unwrap();
    assert_eq!(rot.epoch_id, 2);
    assert_eq!(deliver(&mut device_b.ring, &rot), 0);
    assert_eq!(deliver(&mut device_a, &rot), 1);

    let k2 = st.epoch_key(&steward.realm);
    let new_by_device = device_a.seal(&pid, 2, b"new secret").unwrap();
    let new_by_steward = st.seal(&steward.realm, b"newer secret").unwrap();

    for (block, plain) in [
        (&new_by_device, &b"new secret"[..]),
        (&new_by_steward, &b"newer secret"[..]),
    ] {
        assert_eq!(block.epoch_id, 2);
        // Positive control: the device that was kept reads it.
        assert_eq!(&*device_a.open(block).unwrap(), plain);
        // The keyring path.
        assert!(matches!(
            device_b.ring.open(block).unwrap_err(),
            D1Error::KeyMissing(_)
        ));
        // Its legitimately received epoch-1 key, used directly.
        assert_eq!(
            block.open(&device_b_k1).unwrap_err(),
            D1Error::AeadAuthFailed
        );
        // The epoch-1 key against a block relabelled as epoch 1 (the AAD binds the epoch).
        let mut relabelled = block.clone();
        relabelled.epoch_id = 1;
        assert_eq!(
            relabelled.open(&device_b_k1).unwrap_err(),
            D1Error::AeadAuthFailed
        );
    }

    // Every public artefact it can see: all grants (addressed to others), blocks, and the partition state.
    let mut seen: Vec<Vec<u8>> = rot.grants.iter().map(|g| g.to_canonical_bytes()).collect();
    for b in [&old, &new_by_device, &new_by_steward] {
        seen.push(b.to_canonical_bytes());
    }
    seen.push(format!("{st:?}").into_bytes());
    seen.push(format!("{:?}", device_b.ring).into_bytes());
    assert_ne!(k2.as_bytes(), device_b_k1.as_bytes());
    for blob in &seen {
        assert!(
            !contains(blob, k2.as_bytes()),
            "K_epoch(2) must not appear in any public artefact"
        );
    }

    // It cannot use the grants meant for others, re-label them, or mint its own.
    for g in &rot.grants {
        // Every grant of the rotation is authentic and none is addressed to the revoked device: it tries each and keeps
        // none, and nothing in its keyring changes.
        assert_eq!(
            device_b.ring.accept(g).unwrap(),
            GrantOutcome::NotForThisDevice
        );
        assert!(g
            .open(&steward.certs(), &device_b.seal_key)
            .unwrap()
            .is_none());
    }
    // A grant it signs itself (a key no realm root certified) is refused, not merely "not for this device".
    let self_signed = {
        let own_root = signer();
        let own_steward = certified(&own_root, &steward.realm_id, 1);
        let spec = GrantSpec {
            tag: *st.tag(),
            partition: &pid,
            epoch_id: 2,
            ledger_seq: LEDGER,
            gen: 0,
        };
        EpochGrant::issue_for_tests(&own_steward, &spec, &device_b.ring.public(), &device_b_k1)
            .unwrap()
    };
    assert!(matches!(
        device_b.ring.accept(&self_signed),
        Err(D1Error::InvalidGrant(_) | D1Error::BadSignature)
    ));
    assert!(!device_b.ring.holds(&pid, 2));
    assert_eq!(device_b.ring.latest_epoch(&pid), Some(1));

    // Lazy rotation (3.1A): what it already held stays readable to it...
    assert_eq!(&*device_b.ring.open(&old).unwrap(), b"old secret");
    // ...until the block is re-keyed forward, after which it is out of reach.
    let rekeyed = rekey_block(&old, &device_a, &st).unwrap();
    assert_eq!(rekeyed.epoch_id, 2);
    assert_eq!(&*device_a.open(&rekeyed).unwrap(), b"old secret");
    assert!(matches!(
        device_b.ring.open(&rekeyed).unwrap_err(),
        D1Error::KeyMissing(_)
    ));
    assert_eq!(
        rekeyed.open(&device_b_k1).unwrap_err(),
        D1Error::AeadAuthFailed
    );
}

#[test]
fn a_reader_device_cannot_open_another_partitions_blocks() {
    let steward = Steward::new();
    let (mut a, mut b) = (steward.private("a"), steward.private("b"));
    let dev_a = steward.adversary(&mut a, "phone-a");
    let dev_b = steward.onboard(&mut b, "phone-b");
    let (block_a, block_b) = (
        a.seal(&steward.realm, b"A's diary").unwrap(),
        b.seal(&steward.realm, b"B's diary").unwrap(),
    );
    assert_eq!((block_a.epoch_id, block_b.epoch_id), (1, 1));
    assert_eq!(&*dev_a.ring.open(&block_a).unwrap(), b"A's diary");
    assert_eq!(&*dev_b.open(&block_b).unwrap(), b"B's diary");

    // Same realm, same epoch number, different partition: no key.
    assert!(matches!(
        dev_a.ring.open(&block_b).unwrap_err(),
        D1Error::KeyMissing(_)
    ));
    assert!(matches!(
        dev_b.open(&block_a).unwrap_err(),
        D1Error::KeyMissing(_)
    ));

    // Using A's epoch-1 key directly on B's block, or relabelling B's block as A's, still fails.
    let ka1 = a
        .grant_epoch(&steward.realm, &steward.key, 1, "phone-a", 1)
        .unwrap()
        .open(&steward.certs(), &dev_a.seal_key)
        .unwrap()
        .expect("addressed to phone-a")
        .key;
    assert_eq!(block_b.open(&ka1).unwrap_err(), D1Error::AeadAuthFailed);
    let mut relabelled = block_b.clone();
    relabelled.tag = *a.tag();
    assert_eq!(
        dev_a.ring.open(&relabelled).unwrap_err(),
        D1Error::AeadAuthFailed
    );
    assert!(matches!(
        a.open_with_realm(&steward.realm, &block_b),
        Err(D1Error::InvalidPartition(_))
    ));

    // A grant for A's key is not accepted into a keyring as if it were B's: the tag is part of the record.
    let ga = a
        .grant_epoch(&steward.realm, &steward.key, 1, "phone-a", 1)
        .unwrap();
    let mut as_b = ga.clone();
    as_b.tag = *b.tag();
    let mut ring = steward.keyring(DeviceSealKey::from_bytes(*dev_a.seal_key.to_bytes()));
    assert!(ring.accept(&as_b).is_err());
    assert!(!ring.holds(&b.id(), 1));
    assert!(!ring.holds(&a.id(), 1));
}

#[test]
fn a_device_that_was_never_granted_an_epoch_cannot_open_it() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let mut device_a = steward.onboard(&mut st, "device-a");
    let pid = st.id();
    let e1 = device_a.seal(&pid, 1, b"epoch one").unwrap();
    for _ in 0..2 {
        let rot = st.rotate(&steward.realm, &steward.key, 1).unwrap();
        assert_eq!(deliver(&mut device_a, &rot), 1);
    }
    assert_eq!(st.epoch_id(), 3);
    let e3 = device_a.seal(&pid, 3, b"epoch three").unwrap();

    // Enrolled and granted nothing: reads nothing.
    let mut nothing = steward.keyring(DeviceSealKey::generate().unwrap());
    steward.enrol(&mut st, "nothing", nothing.public()).unwrap();
    assert!(matches!(
        nothing.open(&e1).unwrap_err(),
        D1Error::KeyMissing(_)
    ));
    assert!(matches!(
        nothing.seal(&pid, 3, b"x").unwrap_err(),
        D1Error::KeyMissing(_)
    ));

    // Granted epoch 3 only: reads 3, not 1.
    let g3 = st
        .grant_epoch(&steward.realm, &steward.key, 1, "nothing", 3)
        .unwrap();
    assert_eq!(nothing.accept(&g3).unwrap(), GrantOutcome::Accepted);
    assert_eq!(&*nothing.open(&e3).unwrap(), b"epoch three");
    assert!(matches!(
        nothing.open(&e1).unwrap_err(),
        D1Error::KeyMissing(_)
    ));
    assert_eq!(nothing.latest_epoch(&pid), Some(3));
    assert!(nothing.holds(&pid, 3) && !nothing.holds(&pid, 2));

    // The steward will not grant a future or zero epoch, or to a device that is not enrolled.
    for epoch in [0, 4] {
        assert!(matches!(
            st.grant_epoch(&steward.realm, &steward.key, 1, "nothing", epoch),
            Err(D1Error::InvalidKey(_))
        ));
    }
    assert_eq!(
        st.grant_epoch(&steward.realm, &steward.key, 1, "stranger", 1)
            .unwrap_err(),
        D1Error::KeyMissing("stranger".into())
    );
    st.revoke_device(&steward.realm, &steward.key, 1, "nothing")
        .unwrap();
    assert_eq!(
        st.grant_epoch(&steward.realm, &steward.key, 1, "nothing", 1)
            .unwrap_err(),
        D1Error::KeyMissing("nothing".into())
    );
}

#[test]
fn a_grant_opens_only_for_its_intended_device() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let mut device_a = steward.adversary(&mut st, "device-a");
    let device_b = steward.adversary(&mut st, "device-b");
    let g = st
        .grant_epoch(&steward.realm, &steward.key, 1, "device-a", 1)
        .unwrap();

    let opened = g
        .open(&steward.certs(), &device_a.seal_key)
        .unwrap()
        .expect("addressed to device-a");
    assert_eq!(
        opened.key.as_bytes(),
        st.epoch_key(&steward.realm).as_bytes()
    );
    assert_eq!(opened.partition, st.id());

    // Another device's key does not open it, and that is not an error: the grant is simply not its own.
    assert!(g
        .open(&steward.certs(), &device_b.seal_key)
        .unwrap()
        .is_none());
    // A keyring of that device refuses to keep it, and is left unchanged.
    let mut fresh_device_b =
        steward.keyring(DeviceSealKey::from_bytes(*device_b.seal_key.to_bytes()));
    assert_eq!(
        fresh_device_b.accept(&g).unwrap(),
        GrantOutcome::NotForThisDevice
    );
    assert!(!fresh_device_b.holds(&st.id(), 1));
    assert_eq!(fresh_device_b.tag_of(&st.id()), None);
    // A different realm root is not trusted: the grant does not verify at all.
    let stranger = Steward::new();
    assert!(g.open(&stranger.certs(), &device_a.seal_key).is_err());
    // The signature is checked before the HPKE open: a grant with a bad signature never reaches it.
    let mut tampered = g.clone();
    tampered.sealed[0] ^= 1;
    assert_eq!(
        tampered
            .open(&steward.certs(), &device_a.seal_key)
            .unwrap_err(),
        D1Error::BadSignature
    );
    // Two device ids cannot share a seal key, so a grant for "device-b" is never sealed to device_a's key.
    assert_eq!(
        steward
            .re_enrol(&mut st, "device-b", device_a.ring.public())
            .unwrap_err(),
        D1Error::SealKeyInUse
    );
    let for_device_b = st
        .grant_epoch(&steward.realm, &steward.key, 1, "device-b", 1)
        .unwrap();
    assert_eq!(
        device_a.ring.accept(&for_device_b).unwrap(),
        GrantOutcome::NotForThisDevice
    );
    assert_eq!(
        fresh_device_b.accept(&for_device_b).unwrap(),
        GrantOutcome::Accepted
    );
}

#[test]
fn tampering_with_a_grant_fails_closed() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let dev = steward.adversary(&mut st, "device-a");
    let mut ring = steward.keyring(DeviceSealKey::from_bytes(*dev.seal_key.to_bytes()));
    let g = st
        .grant_epoch(&steward.realm, &steward.key, 1, "device-a", 1)
        .unwrap();

    let tampers: Vec<(&str, Tamper)> = vec![
        (
            "tag",
            Box::new(|t| t.tag = PartitionTag::from_bytes([3; 16])),
        ),
        ("epoch", Box::new(|t| t.epoch_id += 1)),
        ("ledger sequence", Box::new(|t| t.ledger_seq += 1)),
        ("enc", Box::new(|t| t.enc[0] ^= 1)),
        ("sealed key", Box::new(|t| t.sealed[0] ^= 1)),
        (
            "sealed tag",
            Box::new(|t| *t.sealed.last_mut().unwrap() ^= 1),
        ),
        ("certificate serial", Box::new(|t| t.cert_serial += 1)),
        ("signature", Box::new(|t| t.signature[0] ^= 1)),
    ];
    for (what, tamper) in tampers {
        let mut t = g.clone();
        tamper(&mut t);
        assert!(
            not_taken(ring.accept(&t)),
            "tampered {what} must be refused"
        );
        assert!(
            !ring.holds(&st.id(), 1),
            "tampered {what} left a key behind"
        );
        assert_eq!(ring.tag_of(&st.id()), None);
    }

    // The wire form is strict too: every truncation, trailing bytes, and bit flips either fail to parse or fail to verify.
    let bytes = g.to_canonical_bytes();
    for cut in 0..bytes.len() {
        assert!(EpochGrant::from_canonical_bytes(&bytes[..cut]).is_err());
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(EpochGrant::from_canonical_bytes(&trailing).is_err());
    for i in 0..bytes.len() {
        let mut flipped = bytes.clone();
        flipped[i] ^= 0x01;
        if let Ok(t) = EpochGrant::from_canonical_bytes(&flipped) {
            assert!(
                not_taken(ring.accept(&t)),
                "bit flip at byte {i} was accepted"
            );
        }
    }
    assert!(!ring.holds(&st.id(), 1));

    // Untouched, it works, and a replay is harmless.
    assert_eq!(
        ring.accept(&EpochGrant::from_canonical_bytes(&bytes).unwrap())
            .unwrap(),
        GrantOutcome::Accepted
    );
    assert_eq!(ring.accept(&g).unwrap(), GrantOutcome::Accepted);
    assert!(ring.holds(&st.id(), 1));
}

/// A tampered grant is either refused or waits for a certificate it names; it is never taken.
fn not_taken(r: D1Result<GrantOutcome>) -> bool {
    matches!(r, Err(_) | Ok(GrantOutcome::AwaitingCertificate))
}

#[test]
fn a_bad_device_key_is_refused_at_enrolment_and_revoking_another_device_still_works() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let mut device_a = steward.onboard(&mut st, "device-a");
    let _device_b = steward.onboard(&mut st, "device-b");

    // The all-zero key, the identity point (u = 1) and the order-8 points all give an all-zero shared secret.
    let mut one = [0u8; 32];
    one[0] = 1;
    let low_order = [
        [0u8; 32],
        one,
        hex_key("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        hex_key("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
    ];
    for k in low_order {
        let bad = DeviceSealPublic::from_bytes(k);
        // An honest device does not even attest it ...
        assert!(matches!(
            steward.attest(st.tag(), "broken", [1u8; 16], &bad),
            Err(D1Error::InvalidKey(_))
        ));
        // ... and the steward refuses it when the attestation is made by hand.
        let challenge = steward.challenge(&mut st, "broken").unwrap();
        let forced = steward.attest_unchecked(st.tag(), "broken", challenge, &bad);
        assert!(
            matches!(
                st.enroll(
                    &steward.key,
                    &steward.roster(),
                    "broken",
                    &challenge,
                    bad,
                    &forced
                ),
                Err(D1Error::InvalidKey(_))
            ),
            "low-order key {} must be refused at enrolment",
            hex::encode(k)
        );
        assert!(!st.is_enrolled("broken"));
    }
    // Re-enrolling an existing device under a bad key is refused too, and leaves its good key in place.
    let zero = DeviceSealPublic::from_bytes([0u8; 32]);
    let challenge = steward.challenge(&mut st, "device-a").unwrap();
    assert!(st
        .enroll(
            &steward.key,
            &steward.roster(),
            "device-a",
            &challenge,
            zero,
            &steward.attest_unchecked(st.tag(), "device-a", challenge, &zero)
        )
        .is_err());
    assert!(st
        .grant_epoch(&steward.realm, &steward.key, 1, "device-a", 1)
        .is_ok());

    // Nothing broken is enrolled, so revoking a different device works.
    let rot = st
        .revoke_device(&steward.realm, &steward.key, 1, "device-b")
        .unwrap();
    assert_eq!((rot.epoch_id, rot.grants.len()), (2, 1));
    assert_eq!(st.minimum_write_epoch(), 2);
    assert_eq!(deliver(&mut device_a, &rot), 1);
    // A plain rotation does not raise the write floor.
    let rot = st.rotate(&steward.realm, &steward.key, 1).unwrap();
    assert_eq!((rot.epoch_id, st.minimum_write_epoch()), (3, 2));
}

fn hex_key(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

#[test]
fn id_length_bounds_are_exact() {
    // MAX_DEVICE_ID_LEN = 64: the roster refuses an empty or one-over device id and accepts the bound itself. A grant
    // carries no device id; the partition name inside it must be a canonical id (the longest ones are 79 bytes).
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let public = || DeviceSealKey::generate().unwrap().public();
    assert!(steward.enrol(&mut st, &"d".repeat(64), public()).is_ok());
    assert!(steward.enrol(&mut st, &"d".repeat(65), public()).is_err());
    assert!(steward.enrol(&mut st, "", public()).is_err());
    assert!(!st.is_enrolled(&"d".repeat(65)));

    let longest = PartitionKind::person_private(&"a".repeat(64)).unwrap();
    assert_eq!(longest.id().len(), 79);
    let mut big = steward.state_of(longest);
    let ring = steward.onboard(&mut big, "device-a");
    let g = big
        .grant_epoch(&steward.realm, &steward.key, 1, "device-a", 1)
        .unwrap();
    assert_eq!(
        EpochGrant::from_canonical_bytes(&g.to_canonical_bytes()).unwrap(),
        g
    );
    assert!(ring.holds(&big.id(), 1));
}

#[test]
fn re_enrolling_replaces_the_public_key_and_a_restored_seal_key_keeps_working() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let seed = *DeviceSealKey::generate().unwrap().to_bytes();
    let mut old = steward.keyring(DeviceSealKey::from_bytes(seed));
    steward.enrol(&mut st, "device-a", old.public()).unwrap();
    // The device persists its key and later restores it: grants still open.
    let mut restored = steward.keyring(DeviceSealKey::from_bytes(seed));
    let g = st
        .grant_epoch(&steward.realm, &steward.key, 1, "device-a", 1)
        .unwrap();
    assert_eq!(restored.accept(&g).unwrap(), GrantOutcome::Accepted);
    assert_eq!(old.accept(&g).unwrap(), GrantOutcome::Accepted);

    // The device lost its key and is re-enrolled under a new one: new grants no longer open for the old key.
    let new_key = DeviceSealKey::generate().unwrap();
    steward
        .re_enrol(&mut st, "device-a", new_key.public())
        .unwrap();
    let g_new = st
        .grant_epoch(&steward.realm, &steward.key, 1, "device-a", 1)
        .unwrap();
    let mut stale = steward.keyring(DeviceSealKey::from_bytes(seed));
    assert_eq!(
        stale.accept(&g_new).unwrap(),
        GrantOutcome::NotForThisDevice
    );
    let mut fresh = steward.keyring(new_key);
    assert_eq!(fresh.accept(&g_new).unwrap(), GrantOutcome::Accepted);
}

#[test]
fn debug_output_never_prints_key_material() {
    // `Debug` prints byte arrays as decimal lists, so that is what a leak would look like (not hex).
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let device_a = steward.onboard(&mut st, "device-a");
    let seal = DeviceSealKey::generate().unwrap();
    let k1 = st.epoch_key(&steward.realm);
    let decimal = |b: &[u8]| {
        b.iter()
            .map(|x| x.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let secrets: [(&str, String); 4] = [
        ("epoch key", decimal(&k1.as_bytes()[..12])),
        ("realm key", decimal(&steward.realm.as_bytes()[..12])),
        ("seal key", decimal(&seal.to_bytes()[..12])),
        ("realm root key", decimal(&steward.root.to_bytes()[..12])),
    ];
    let dumps: [String; 6] = [
        format!("{device_a:?}"),
        format!("{st:?}"),
        format!("{seal:?}"),
        format!("{k1:?}"),
        format!("{:?}", steward.realm),
        format!("{:?}", steward.key),
    ];
    for dump in &dumps {
        for (what, needle) in &secrets {
            assert!(!dump.contains(needle.as_str()), "{what} leaked into {dump}");
        }
    }
    assert_eq!(format!("{k1:?}"), "KEpoch([redacted])");
    assert_eq!(format!("{seal:?}"), "DeviceSealKey([redacted])");
    assert!(format!("{device_a:?}").contains("DeviceKeyring"));

    // Positive control: the checker does see a leak when there is one (this is what a plain derived Debug prints).
    assert!(format!("{:?}", k1.as_bytes()).contains(&secrets[0].1));

    // The steward surface that remains still works.
    let block = st.seal(&steward.realm, b"x").unwrap();
    assert_eq!(&*device_a.open(&block).unwrap(), b"x");
    assert_eq!(&*st.open_with_realm(&steward.realm, &block).unwrap(), b"x");
}
