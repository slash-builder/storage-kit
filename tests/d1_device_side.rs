//! What a device can do with the public API alone. A device holds its seal key, its keyring and its device secrets; it does
//! not hold the steward's `PartitionState`, which is what [`SecretStore::new`] needs. These tests build the store the way a
//! device does, from the partition's tag.

mod common;

use common::{fresh, pubkey, writer_key, Steward};
use storage_kit::d1::*;

/// A steward with one partition and a device that is enrolled and holds every epoch so far.
fn env() -> (Steward, PartitionState, DeviceKeyring, WriterKey) {
    let steward = Steward::new();
    let mut st = steward.stewardship();
    let device = steward.onboard(&mut st, "device-a");
    let w = writer_key(&steward.realm_id, st.tag(), 1);
    (steward, st, device, w)
}

/// The store a device builds: only the tag, and the certificate handle of its keyring.
fn device_store(st: &PartitionState, device: &DeviceKeyring) -> SecretStore {
    SecretStore::for_tag(*st.tag(), device.certificate_handle().clone())
}

#[test]
fn a_store_made_from_a_tag_is_as_gated_as_one_made_from_the_partition_state() {
    let (steward, st, device, w) = env();
    let fr = fresh(&st, 1);
    let mut ob = common::outbox_for(MemoryDurable::new()).unwrap();
    let unit = common::granted(st.tag());
    let mut by_tag = device_store(&st, &device);
    let mut by_state = steward.secret_store(&st);
    assert_eq!(by_tag.tag(), by_state.tag());
    // With no writer list for the floor epoch nothing can be written, on either.
    for store in [&mut by_tag, &mut by_state] {
        assert!(store
            .create(&device, &w, &mut ob, &unit, "wifi", b"hunter2", &fr)
            .is_err());
    }
    assert_eq!(ob.counter(&pubkey(&w), &[0; KEY_ID_LEN]), 0);
    // A stale floor is refused, after the list is added too.
    let list = steward.list(&st, 1, &[&w]);
    for store in [&mut by_tag, &mut by_state] {
        store.add_writer_list(&list).unwrap();
    }
    let mut stale = fresh(&st, 1);
    stale.now += 8 * 24 * 60 * 60;
    for store in [&mut by_tag, &mut by_state] {
        assert_eq!(
            store
                .create(&device, &w, &mut ob, &unit, "wifi", b"hunter2", &stale)
                .unwrap_err(),
            D1Error::StaleFloor
        );
    }
    // Fresh, the device-made store writes and reads, and a store made from the partition state follows it.
    let (id, record) = by_tag
        .create(&device, &w, &mut ob, &unit, "wifi", b"hunter2", &fr)
        .unwrap();
    assert_eq!(&*by_tag.get(&device, &id, &fr).unwrap(), b"hunter2");
    assert_eq!(by_tag.name_of(&id), Some("wifi"));
    let report = by_state.sync_from(&by_tag);
    assert_eq!(
        (report.applied, report.waiting, report.invalid.len()),
        (1, 0, 0)
    );
    assert_eq!(&*by_state.get(&device, &id, &fr).unwrap(), b"hunter2");
    assert_eq!(
        by_state.cas().snapshot(id.as_bytes()),
        by_tag.cas().snapshot(id.as_bytes())
    );
    assert_eq!(record.writer_pub, pubkey(&w));
}

#[test]
fn a_cas_store_for_another_partition_is_refused_by_the_device_side_constructor() {
    let (steward, st, device, _w) = env();
    let other = steward.private("person-a");
    assert_ne!(st.tag(), other.tag());
    let cas = CasMutableStore::new(*other.tag(), device.certificate_handle().clone());
    assert!(matches!(
        SecretStore::with_cas_for_tag(st.tag(), cas),
        Err(D1Error::InvalidPartition(_))
    ));
    let cas = CasMutableStore::new(*st.tag(), device.certificate_handle().clone());
    let store = SecretStore::with_cas_for_tag(st.tag(), cas).unwrap();
    assert_eq!(store.tag(), st.tag());
}

#[test]
fn a_device_follows_a_rotation_through_the_public_api_alone() {
    let (steward, mut st, mut device, w1) = env();
    let mut other = steward.onboard(&mut st, "device-b");
    let w2 = writer_key(&steward.realm_id, st.tag(), 2);
    let mut ob = common::outbox_for(MemoryDurable::new()).unwrap();
    let unit = common::granted(st.tag());
    // The steward's store, and the device's: made from the tag, taught the steward's list for epoch 1.
    let mut steward_store = steward.secret_store_with(&st, &[&w1, &w2]);
    let mut store = device_store(&st, &device);
    store
        .add_writer_list(&steward.list(&st, 1, &[&w1, &w2]))
        .unwrap();
    let fr1 = fresh(&st, 1);
    let (old, _) = store
        .create(&device, &w1, &mut ob, &unit, "wifi", b"before", &fr1)
        .unwrap();
    assert_eq!(steward_store.sync_from(&store).applied, 1);

    // The steward removes the other device: the device's writer key goes from the list, and the partition moves to epoch 2.
    let (grants, removal) = steward_store
        .revoke_device(
            &mut st,
            &steward.realm,
            &steward.key,
            1,
            "device-b",
            &[pubkey(&w2)],
        )
        .unwrap();
    assert_eq!((grants.epoch_id, removal.list.epoch), (2, 2));
    let fr2 = fresh(&st, 2);

    // Until the device has learnt the new list it holds no live list for epoch 2: it neither reads nor writes there.
    assert_eq!(
        store
            .create(&device, &w1, &mut ob, &unit, "bank", b"after", &fr2)
            .unwrap_err(),
        D1Error::StaleFloor
    );
    // Learn the steward's fact, then the grant: with the list but not the key the device still cannot write ...
    store.add_writer_list(&removal.list).unwrap();
    assert!(matches!(
        store.create(&device, &w1, &mut ob, &unit, "bank", b"after", &fr2),
        Err(D1Error::KeyMissing(_))
    ));
    // ... and with the grant it can, and it still reads what it wrote at epoch 1.
    let report = device.accept_all(&grants.grants).unwrap();
    assert_eq!((report.accepted, report.not_for_this_device), (1, 0));
    assert_eq!(device.granted_gen(st.tag(), 2), Some(0));
    let (new, _) = store
        .create(&device, &w1, &mut ob, &unit, "bank", b"after", &fr2)
        .unwrap();
    assert_eq!(&*store.get(&device, &new, &fr2).unwrap(), b"after");
    assert_eq!(&*store.get(&device, &old, &fr2).unwrap(), b"before");
    // The removed device holds neither the grant nor the key of epoch 2: what the device wrote there is closed to it.
    assert_eq!(other.accept_all(&grants.grants).unwrap().accepted, 0);
    let block = store.replication_block(&new).unwrap();
    assert!(matches!(other.open(&block), Err(D1Error::KeyMissing(_))));
}
