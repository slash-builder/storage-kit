//! Writer keys end to end: a device derives one per partition from its device root and the generation in its grants, and
//! the steward verifies the registration against the identity key the realm's roster lists for that device.

mod common;

use common::{Steward, LEDGER};
use std::collections::BTreeSet;
use storage_kit::d1::*;

#[test]
fn a_device_registers_the_writer_key_its_grants_and_root_give_it() {
    let steward = Steward::new();
    let realm_id = steward.vk().realm_id();
    let mut st = steward.private("person-a");
    let secrets = DeviceSecrets::generate().unwrap();
    steward
        .enrol(&mut st, "device-a", secrets.seal_key().public())
        .unwrap();
    steward.bump(&mut st, "device-a").unwrap();
    steward.bump(&mut st, "device-a").unwrap();
    let mut ring = steward.keyring(DeviceSealKey::from_bytes(*secrets.seal_key().to_bytes()));
    let g = st
        .grant_epoch(&steward.realm, &steward.key, LEDGER, "device-a", 1)
        .unwrap();
    assert_eq!(ring.accept(&g).unwrap(), GrantOutcome::Accepted);

    // The device reads its generation from the grant it holds, derives the key and registers it.
    let gen = ring.granted_gen(st.tag(), 1).unwrap();
    assert_eq!(gen, 2);
    let writer = derive_writer_key(secrets.device_root(), &realm_id, st.tag(), gen);
    let identity = steward.identity_of("device-a");
    let reg = WriterKeyRegistration::create(
        &identity,
        &writer,
        &realm_id,
        st.tag(),
        gen,
        &secrets.seal_key().public(),
    )
    .unwrap();

    // The steward takes the registration over the wire and checks it against its roster: the identity key listed for the
    // device, and the seal key it enrolled the device under.
    let received = WriterKeyRegistration::from_bytes(&reg.to_bytes()).unwrap();
    let roster = steward.roster();
    let listed = received
        .verify(&realm_id, &roster["device-a"])
        .expect("the registration verifies");
    assert_eq!(listed, writer.public());
    assert_eq!(received.device_seal_pub, secrets.seal_key().public());
    assert_eq!((received.tag, received.gen), (*st.tag(), gen));

    // Another device's identity key does not vouch for it.
    steward.identity_of("device-b");
    assert!(received
        .verify(&realm_id, &steward.roster()["device-b"])
        .is_err());
}

#[test]
fn a_restored_device_re_derives_its_keys_and_a_re_enrolled_one_does_not() {
    let realm_id = Steward::new().vk().realm_id();
    let tag = PartitionTag::from_bytes([1; 16]);
    let secrets = DeviceSecrets::generate().unwrap();
    let key =
        |s: &DeviceSecrets, gen| derive_writer_key(s.device_root(), &realm_id, &tag, gen).public();

    // One backup of the unit brings back every writer key at every generation.
    let restored = DeviceSecrets::from_bytes(&secrets.to_bytes()[..]).unwrap();
    for gen in [0, 1, 7, u32::MAX] {
        assert_eq!(key(&restored, gen), key(&secrets, gen));
    }
    // Re-enrolling draws a new seal key and a new root: none of the earlier writer keys comes back, at any generation.
    let before: BTreeSet<_> = (0..20).map(|g| key(&secrets, g).to_bytes()).collect();
    let public = secrets.seal_key().public();
    let again = secrets.re_enrolled().unwrap();
    assert_ne!(again.seal_key().public(), public);
    let after: BTreeSet<_> = (0..20).map(|g| key(&again, g).to_bytes()).collect();
    assert_eq!(before.len(), 20);
    assert_eq!(after.len(), 20);
    assert!(before.is_disjoint(&after));
    // Two devices never share a writer key for a partition.
    let other = DeviceSecrets::generate().unwrap();
    assert_ne!(key(&other, 0), key(&again, 0));
}

#[test]
fn nothing_a_device_publishes_reveals_its_root_or_links_its_partitions() {
    let steward = Steward::new();
    let realm_id = steward.vk().realm_id();
    let secrets = DeviceSecrets::generate().unwrap();
    let identity = steward.identity_of("device-a");
    let (t1, t2) = (
        PartitionTag::from_bytes([1; 16]),
        PartitionTag::from_bytes([2; 16]),
    );
    let regs: Vec<_> = [(&t1, 0u32), (&t2, 0), (&t1, 1)]
        .into_iter()
        .map(|(tag, gen)| {
            let w = derive_writer_key(secrets.device_root(), &realm_id, tag, gen);
            WriterKeyRegistration::create(
                &identity,
                &w,
                &realm_id,
                tag,
                gen,
                &secrets.seal_key().public(),
            )
            .unwrap()
        })
        .collect();
    let root = secrets.device_root().as_bytes();
    let seal = *secrets.seal_key().to_bytes();
    for r in &regs {
        let bytes = r.to_bytes();
        assert!(!common::contains(&bytes, root));
        assert!(!common::contains(&bytes, &seal));
    }
    // Different partitions (and generations) present unrelated writer keys.
    let pubs: BTreeSet<_> = regs.iter().map(|r| r.writer_pub).collect();
    assert_eq!(pubs.len(), 3);
    assert!(!format!("{secrets:?}").contains("device-a"));
    assert_eq!(format!("{secrets:?}"), "DeviceSecrets([redacted])");
}

#[test]
fn a_device_restored_from_a_stale_backup_writes_only_with_a_generation_above_everything_the_backup_recorded(
) {
    let steward = Steward::new();
    let realm_id = steward.vk().realm_id();
    let mut st = steward.private("person-a");
    let tag = *st.tag();
    let mut secrets = DeviceSecrets::generate().unwrap();
    steward
        .enrol(&mut st, "device-a", secrets.seal_key().public())
        .unwrap();
    let mut ring = steward.keyring(DeviceSealKey::from_bytes(*secrets.seal_key().to_bytes()));

    // The device is delivered each generation in a grant, and records it in its secrets as it does.
    let mut ledger = LEDGER;
    let mut deliver =
        |st: &PartitionState, ring: &mut DeviceKeyring, secrets: &mut DeviceSecrets| {
            ledger += 1;
            let g = st
                .grant_epoch(&steward.realm, &steward.key, ledger, "device-a", 1)
                .unwrap();
            assert_eq!(ring.accept(&g).unwrap(), GrantOutcome::Accepted);
            let gen = ring.granted_gen(&tag, 1).unwrap();
            secrets.record_gen_persisted(tag, gen, |_| Ok(())).unwrap();
            (gen, g)
        };
    let (g0, _) = deliver(&st, &mut ring, &mut secrets);
    steward.bump(&mut st, "device-a").unwrap();
    let (g1, old_grant) = deliver(&st, &mut ring, &mut secrets);
    assert_eq!((g0, g1), (0, 1));

    // A backup is taken here: it records generation 1. The device goes on to use generations 2 and 3.
    let backup = secrets.to_bytes().to_vec();
    let mut used = vec![];
    for _ in 0..2 {
        steward.bump(&mut st, "device-a").unwrap();
        let (gen, _) = deliver(&st, &mut ring, &mut secrets);
        used.push(derive_writer_key(secrets.device_root(), &realm_id, &tag, gen).public());
    }
    assert_eq!(secrets.max_gen(&tag), Some(3));

    // The device is lost and restored from the stale backup: it says it was restored, and it knows only generation 1.
    let restored = DeviceSecrets::from_bytes(&backup).unwrap();
    assert_eq!(restored.restore_status(None), RestoreStatus::Restored);
    assert_eq!(restored.max_gen(&tag), Some(1));
    let mut ring2 = steward.keyring(DeviceSealKey::from_bytes(*restored.seal_key().to_bytes()));
    // The grant it can still find (generation 1) does not clear it, and so does not let it write.
    assert_eq!(ring2.accept(&old_grant).unwrap(), GrantOutcome::Accepted);
    assert_eq!(ring2.granted_gen(&tag, 1), Some(1));
    assert!(!restored.clears_restore(&tag, ring2.granted_gen(&tag, 1).unwrap()));

    // The steward bumps the generation on restore. The new grant carries a generation above everything the backup
    // recorded, which clears the device, and the key it derives is not one the lost device ever used.
    let new_gen = steward.bump(&mut st, "device-a").unwrap();
    assert_eq!(new_gen, 4);
    ledger += 1;
    let fresh = st
        .grant_epoch(&steward.realm, &steward.key, ledger, "device-a", 1)
        .unwrap();
    assert_eq!(ring2.accept(&fresh).unwrap(), GrantOutcome::Accepted);
    let granted = ring2.granted_gen(&tag, 1).unwrap();
    assert_eq!(granted, 4);
    assert!(restored.clears_restore(&tag, granted));
    let new_key = derive_writer_key(restored.device_root(), &realm_id, &tag, granted);
    assert!(!used.contains(&new_key.public()));
    for gen in 0..=3 {
        assert_ne!(
            derive_writer_key(restored.device_root(), &realm_id, &tag, gen).public(),
            new_key.public()
        );
    }
    // The steward accepts the registration of that key.
    let reg = WriterKeyRegistration::create(
        &steward.identity_of("device-a"),
        &new_key,
        &realm_id,
        &tag,
        granted,
        &restored.seal_key().public(),
    )
    .unwrap();
    st.verify_registration(&steward.key, &steward.roster(), "device-a", &reg)
        .unwrap();
}
