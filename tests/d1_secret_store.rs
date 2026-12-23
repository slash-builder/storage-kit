//! The secret store: one block per secret, each secret its own CAS key, every writer authorised by the steward's lists, a
//! device that was removed unable to read what came after it or to take a head, and reads and writes that fail closed when
//! the ledger floor the device holds is stale.

mod common;

use common::{deliver, fresh, pubkey, writer_key, Steward, NOW};
use storage_kit::d1::*;

fn env() -> (Steward, PartitionState, DeviceKeyring, WriterKey) {
    let steward = Steward::new();
    let mut st = steward.stewardship();
    let device_a = steward.onboard(&mut st, "device-a");
    let w = writer_key(&steward.realm_id, st.tag(), 1);
    (steward, st, device_a, w)
}

fn id() -> SecretId {
    SecretId::generate().unwrap()
}

#[test]
fn a_secret_id_prints_as_lower_case_hex() {
    let id = SecretId::from_bytes([0xab; 16]);
    assert_eq!(id.to_hex(), "ab".repeat(16));
    assert_eq!(format!("{id:?}"), format!("SecretId({})", "ab".repeat(16)));
    assert_eq!(SecretId::from_bytes([0x01; 16]).to_hex().len(), 32);
}

#[test]
fn one_block_per_secret_and_concurrent_additions_merge_cleanly() {
    let mut ob = common::outbox_for(MemoryDurable::new()).unwrap();
    let (steward, st, device_a, w) = env();
    let fr = fresh(&st, 1);
    let (mut a, mut b) = (
        steward.secret_store_with(&st, &[&w]),
        steward.secret_store_with(&st, &[&w]),
    );
    let (wifi, bank) = (id(), id());
    a.put(
        &device_a,
        &w,
        &mut ob,
        &common::granted(st.tag()),
        &wifi,
        "secret",
        b"hunter2",
        &fr,
    )
    .unwrap();
    b.put(
        &device_a,
        &w,
        &mut ob,
        &common::granted(st.tag()),
        &bank,
        "secret",
        b"correct horse",
        &fr,
    )
    .unwrap();
    assert_ne!(
        a.replication_block(&wifi).unwrap().content_hash(),
        b.replication_block(&bank).unwrap().content_hash()
    );
    assert_eq!(a.cas().head(wifi.as_bytes()).unwrap().rev, 1);

    let ra = a.sync_from(&b);
    let rb = b.sync_from(&a);
    assert_eq!((ra.applied, ra.waiting, ra.invalid.len()), (1, 0, 0));
    assert_eq!((rb.applied, rb.waiting, rb.invalid.len()), (1, 0, 0));
    for store in [&a, &b] {
        let mut ids = store.replication_ids();
        ids.sort();
        let mut want = vec![wifi, bank];
        want.sort();
        assert_eq!(ids, want);
        assert_eq!(&*store.get(&device_a, &wifi, &fr).unwrap(), b"hunter2");
        assert_eq!(
            &*store.get(&device_a, &bank, &fr).unwrap(),
            b"correct horse"
        );
        assert!(store.cas().conflicts(wifi.as_bytes()).is_empty());
        assert!(store.cas().conflicts(bank.as_bytes()).is_empty());
    }

    // Updating one secret leaves the other block untouched, and a peer that is behind just fast-forwards.
    let bank_before = a.replication_block(&bank).unwrap().content_hash();
    a.put(
        &device_a,
        &w,
        &mut ob,
        &common::granted(st.tag()),
        &wifi,
        "secret",
        b"hunter3",
        &fr,
    )
    .unwrap();
    assert_eq!(
        a.replication_block(&bank).unwrap().content_hash(),
        bank_before
    );
    let r = b.sync_from(&a);
    assert_eq!((r.applied, r.waiting, r.invalid.len()), (1, 0, 0));
    assert_eq!(&*b.get(&device_a, &wifi, &fr).unwrap(), b"hunter3");
}

#[test]
fn the_same_secret_edited_on_two_replicas_is_a_conflict_both_replicas_decide_alike() {
    let mut ob = common::outbox_for(MemoryDurable::new()).unwrap();
    let (steward, st, device_a, w1) = env();
    let w2 = writer_key(&steward.realm_id, st.tag(), 2);
    let fr = fresh(&st, 1);
    let (mut a, mut b) = (
        steward.secret_store_with(&st, &[&w1, &w2]),
        steward.secret_store_with(&st, &[&w1, &w2]),
    );
    let wifi = id();
    a.put(
        &device_a,
        &w1,
        &mut ob,
        &common::granted(st.tag()),
        &wifi,
        "secret",
        b"v1",
        &fr,
    )
    .unwrap();
    b.sync_from(&a);
    let from_a = a
        .put(
            &device_a,
            &w1,
            &mut ob,
            &common::granted(st.tag()),
            &wifi,
            "secret",
            b"from-a",
            &fr,
        )
        .unwrap();
    let from_b = b
        .put(
            &device_a,
            &w2,
            &mut ob,
            &common::granted(st.tag()),
            &wifi,
            "secret",
            b"from-b",
            &fr,
        )
        .unwrap();
    a.sync_from(&b);
    b.sync_from(&a);

    assert_eq!(
        a.cas().snapshot(wifi.as_bytes()),
        b.cas().snapshot(wifi.as_bytes())
    );
    assert_eq!(a.cas().conflicts(wifi.as_bytes()).len(), 1);
    let (lo, hi) = {
        let mut hs = [from_a.record_hash(), from_b.record_hash()];
        hs.sort();
        (hs[0], hs[1])
    };
    assert_eq!(
        a.cas().head(wifi.as_bytes()).unwrap().record_hash,
        lo,
        "the lower hash wins a tie"
    );
    assert_eq!(a.cas().conflicts(wifi.as_bytes()), vec![hi]);
    // Both replicas read the head; the loser's block was replicated too.
    assert_eq!(
        a.get(&device_a, &wifi, &fr).unwrap(),
        b.get(&device_a, &wifi, &fr).unwrap()
    );
    for s in [&a, &b] {
        let loser = s.cas().record(wifi.as_bytes(), &hi).unwrap();
        assert!(s.cas().block_bytes(&loser.target_block_hash).is_some());
    }

    // Settling it is a record: it replicates, and the other replica sees no conflict.
    let m = a
        .resolve_conflict(
            &device_a,
            &w1,
            &mut ob,
            &common::granted(st.tag()),
            &wifi,
            &[hi],
            "wifi-merged",
            b"merged",
            &fr,
        )
        .unwrap();
    assert_eq!(
        a.name_of(&wifi),
        Some("wifi-merged"),
        "the merge names the secret"
    );
    assert_eq!(
        a.cas().head(wifi.as_bytes()).unwrap().record_hash,
        m.record_hash()
    );
    assert!(a.cas().conflicts(wifi.as_bytes()).is_empty());
    b.sync_from(&a);
    assert!(b.cas().conflicts(wifi.as_bytes()).is_empty());
    assert_eq!(&*b.get(&device_a, &wifi, &fr).unwrap(), b"merged");
    assert_eq!(
        a.cas().snapshot(wifi.as_bytes()),
        b.cas().snapshot(wifi.as_bytes())
    );
}

#[cfg(feature = "test-support")]
#[test]
fn a_removed_device_cannot_read_what_came_after_it_nor_take_a_head() {
    let mut ob = common::outbox_for(MemoryDurable::new()).unwrap();
    let (steward, mut st, mut device_a, wv) = env();
    let mut device_b = steward.onboard(&mut st, "device-b");
    let we = writer_key(&steward.realm_id, st.tag(), 2);
    let mut store = steward.secret_store_with(&st, &[&wv, &we]);
    let (before, after) = (id(), id());
    store
        .put(
            &device_a,
            &wv,
            &mut ob,
            &common::granted(st.tag()),
            &before,
            "secret",
            b"1",
            &fresh(&st, 1),
        )
        .unwrap();
    assert_eq!(
        &*store.get(&device_b, &before, &fresh(&st, 1)).unwrap(),
        b"1"
    );

    // A second revocation of the same device, or of one never enrolled, fails and changes nothing.
    let (grants, removal) = store
        .revoke_device(
            &mut st,
            &steward.realm,
            &steward.key,
            1,
            "device-b",
            &[pubkey(&we)],
        )
        .unwrap();
    assert_eq!((grants.epoch_id, removal.list.epoch), (2, 2));
    assert_eq!(removal.list.writers, vec![pubkey(&wv)]);
    assert_eq!(removal.removed, vec![pubkey(&we)]);
    assert_eq!(
        store
            .revoke_device(
                &mut st,
                &steward.realm,
                &steward.key,
                1,
                "device-b",
                &[pubkey(&we)]
            )
            .unwrap_err(),
        D1Error::KeyMissing("device-b".into())
    );
    assert_eq!(st.epoch_id(), 2);
    assert_eq!(store.cas().floor(), Some(2));
    assert_eq!(deliver(&mut device_a, &grants), 1);
    assert_eq!(
        deliver(&mut device_b, &grants),
        0,
        "the removed device is sent nothing"
    );

    let fr = fresh(&st, 2);
    store
        .put(
            &device_a,
            &wv,
            &mut ob,
            &common::granted(st.tag()),
            &after,
            "secret",
            b"2",
            &fr,
        )
        .unwrap();
    assert_eq!(store.replication_block(&after).unwrap().epoch_id, 2);
    // Everything `device_b` ever legitimately received is in its keyring: it reads the old epoch and not the new one.
    assert_eq!(&*store.get(&device_b, &before, &fr).unwrap(), b"1");
    assert!(matches!(
        store.get(&device_b, &after, &fr).unwrap_err(),
        D1Error::KeyMissing(_)
    ));
    assert_eq!(&*store.get(&device_a, &after, &fr).unwrap(), b"2");
    assert!(matches!(
        store.get(&device_a, &id(), &fr),
        Err(D1Error::SecretNotFound(_))
    ));
    // The removed device cannot write: it cannot seal at the new epoch, and even a device that could seal there (device_a,
    // holding epoch 2) is refused with the removed writer key.
    assert!(matches!(
        store.put(
            &device_b,
            &we,
            &mut ob,
            &common::granted(st.tag()),
            &after,
            "secret",
            b"x",
            &fr
        ),
        Err(D1Error::KeyMissing(_))
    ));
    assert_eq!(
        store
            .put(
                &device_a,
                &we,
                &mut ob,
                &common::granted(st.tag()),
                &after,
                "secret",
                b"x",
                &fr
            )
            .unwrap_err(),
        D1Error::NotAWriter
    );

    // It still holds the epoch-1 key, so it can seal a valid epoch-1 block and sign a record on top of the head. The record
    // is stored (the epoch-1 list names the writer: history stays valid) but it is not the head, nor a conflict.
    let old_block = device_b.seal(&st.id(), 1, b"old-epoch value").unwrap();
    let head = store.cas().head(after.as_bytes()).unwrap();
    let rec = CasUpdate::sign_as_writer(
        &we,
        st.tag(),
        *after.as_bytes(),
        head.rev + 1,
        1,
        1,
        &[head.record_hash],
        old_block.content_hash(),
    )
    .unwrap();
    // An old-epoch record may not sit on top of a newer-epoch parent at all.
    assert_eq!(
        store.apply(rec, Some(&old_block)),
        ApplyOutcome::Invalid(InvalidReason::EpochBelowParent)
    );
    // On top of an old-epoch parent it is admitted history, never the head.
    let rec1 = CasUpdate::sign_as_writer(
        &we,
        st.tag(),
        *before.as_bytes(),
        2,
        1,
        1,
        &[store.cas().head(before.as_bytes()).unwrap().record_hash],
        old_block.content_hash(),
    )
    .unwrap();
    let h = rec1.record_hash();
    assert_eq!(store.apply(rec1, Some(&old_block)), ApplyOutcome::Applied);
    assert!(store.cas().orphans(before.as_bytes()).contains(&h));
    assert_ne!(store.cas().head(before.as_bytes()).unwrap().record_hash, h);
    assert_eq!(&*store.get(&device_a, &before, &fr).unwrap(), b"1");
}

#[test]
fn a_device_with_stale_partition_state_cannot_seal_below_the_epoch_it_holds() {
    let mut ob = common::outbox_for(MemoryDurable::new()).unwrap();
    let (steward, mut st, mut device_a, wv) = env();
    let mut device_b = steward.onboard(&mut st, "device-b");
    let we = writer_key(&steward.realm_id, st.tag(), 2);
    let fr1 = fresh(&st, 1);
    // A store replica that never heard about the removal: its floor is still 1.
    let mut store = steward.secret_store_with(&st, &[&wv, &we]);
    let mut current = steward.secret_store_with(&st, &[&wv, &we]);
    let (grants, removal) = current
        .revoke_device(
            &mut st,
            &steward.realm,
            &steward.key,
            1,
            "device-b",
            &[pubkey(&we)],
        )
        .unwrap();
    let list = removal.list;
    assert_eq!(deliver(&mut device_a, &grants), 1);
    assert_eq!(deliver(&mut device_b, &grants), 0);

    let wifi = id();
    // device_a holds epoch 2, so it will not seal a new secret at epoch 1, whatever the replica's floor says.
    assert_eq!(
        store
            .put(
                &device_a,
                &wv,
                &mut ob,
                &common::granted(st.tag()),
                &wifi,
                "secret",
                b"new",
                &fr1
            )
            .unwrap_err(),
        D1Error::EpochBelowMinimum {
            epoch: 1,
            minimum: 2
        }
    );
    assert!(store.replication_ids().is_empty());
    // Once the replica holds the epoch-2 list it writes at epoch 2, and the removed device cannot read it.
    store.add_writer_list(&list).unwrap();
    store
        .put(
            &device_a,
            &wv,
            &mut ob,
            &common::granted(st.tag()),
            &wifi,
            "secret",
            b"new",
            &fresh(&st, 2),
        )
        .unwrap();
    assert_eq!(store.replication_block(&wifi).unwrap().epoch_id, 2);
    assert!(matches!(
        store.get(&device_b, &wifi, &fresh(&st, 2)).unwrap_err(),
        D1Error::KeyMissing(_)
    ));
}

#[test]
fn a_peer_that_never_saw_the_removal_cannot_pull_an_old_epoch_over_a_current_head() {
    let mut ob = common::outbox_for(MemoryDurable::new()).unwrap();
    let (steward, mut st, mut device_a, wv) = env();
    let mut laggard = steward.onboard(&mut st, "laggard"); // never receives the epoch-2 grant
    let _device_b = steward.onboard(&mut st, "device-b");
    let (wl, we) = (
        writer_key(&steward.realm_id, st.tag(), 2),
        writer_key(&steward.realm_id, st.tag(), 3),
    );
    let all = [&wv, &wl, &we];
    let mut current = steward.secret_store_with(&st, &all);
    let mut replica = steward.secret_store_with(&st, &all);
    let fr1 = fresh(&st, 1);
    let wifi = id();
    current
        .put(
            &device_a,
            &wv,
            &mut ob,
            &common::granted(st.tag()),
            &wifi,
            "secret",
            b"v1",
            &fr1,
        )
        .unwrap();
    replica.sync_from(&current);

    // Remove `device_b` on the current replica only: its floor rises to 2 and a new head is written at epoch 2.
    let (grants, _) = current
        .revoke_device(
            &mut st,
            &steward.realm,
            &steward.key,
            1,
            "device-b",
            &[pubkey(&we)],
        )
        .unwrap();
    assert_eq!(deliver(&mut device_a, &grants), 1);
    let fr2 = fresh(&st, 2);
    current
        .put(
            &device_a,
            &wv,
            &mut ob,
            &common::granted(st.tag()),
            &wifi,
            "secret",
            b"v2",
            &fr2,
        )
        .unwrap();
    let head_before = current.cas().head(wifi.as_bytes()).unwrap();
    assert_eq!(head_before.epoch, 2);

    // The lagging replica (epoch 1, a writer still listed) extends the same key and adds a new secret, at epoch 1.
    let lagging = id();
    replica
        .put(
            &laggard,
            &wl,
            &mut ob,
            &common::granted(st.tag()),
            &wifi,
            "secret",
            b"STALE",
            &fr1,
        )
        .unwrap();
    replica
        .put(
            &laggard,
            &wl,
            &mut ob,
            &common::granted(st.tag()),
            &lagging,
            "secret",
            b"old",
            &fr1,
        )
        .unwrap();
    assert_eq!(replica.replication_block(&wifi).unwrap().epoch_id, 1);
    let _ = &mut laggard;

    let report = current.sync_from(&replica);
    assert_eq!((report.waiting, report.invalid.len()), (0, 0), "{report:?}");
    // The key's head is not replaced by the epoch-1 block: the current record is still the head, the older one is only a
    // conflict, and nothing was refused.
    assert_eq!(current.cas().head(wifi.as_bytes()).unwrap(), head_before);
    assert_eq!(current.cas().conflicts(wifi.as_bytes()).len(), 1);
    assert_eq!(current.replication_block(&wifi).unwrap().epoch_id, 2);
    assert_eq!(current.cas().status(wifi.as_bytes()), HeadStatus::Current);
    // A secret that is new to this store replicates as history (lagging peers lose nothing): it is below the floor.
    assert!(current.replication_ids().contains(&lagging));
    assert_eq!(
        current.cas().status(lagging.as_bytes()),
        HeadStatus::BelowFloor
    );
    assert_eq!(&*current.get(&device_a, &lagging, &fr2).unwrap(), b"old");
}

#[test]
fn a_peer_that_lacks_a_block_is_not_believed_and_a_later_complete_sync_succeeds() {
    let mut ob = common::outbox_for(MemoryDurable::new()).unwrap();
    let (steward, st, device_a, w) = env();
    let fr = fresh(&st, 1);
    let (mut peer, mut local) = (
        steward.secret_store_with(&st, &[&w]),
        steward.secret_store_with(&st, &[&w]),
    );
    let wifi = id();
    peer.put(
        &device_a,
        &w,
        &mut ob,
        &common::granted(st.tag()),
        &wifi,
        "secret",
        b"v1",
        &fr,
    )
    .unwrap();
    local.sync_from(&peer);
    let old_head = local.cas().head(wifi.as_bytes()).unwrap();
    assert_eq!(&*local.get(&device_a, &wifi, &fr).unwrap(), b"v1");
    peer.put(
        &device_a,
        &w,
        &mut ob,
        &common::granted(st.tag()),
        &wifi,
        "secret",
        b"v2",
        &fr,
    )
    .unwrap();
    let v2_hash = peer.replication_block(&wifi).unwrap().content_hash();

    // A partial replica: it holds the signed records (a valid chain) but not the v2 block.
    let mut facts = peer.cas().offered_facts();
    facts.blocks.retain(|(a, _)| *a != v2_hash);
    let mut cas = CasMutableStore::new(*st.tag(), steward.certs());
    for list in &facts.lists {
        cas.add_list(list).unwrap();
    }
    for record in facts.records {
        let block = facts
            .blocks
            .iter()
            .find(|(a, _)| *a == record.target_block_hash);
        match block {
            Some((_, bytes)) => cas.apply_with_block(record, bytes),
            None => cas.apply(record),
        };
    }
    let partial = SecretStore::with_cas(&st, cas).unwrap();
    assert!(
        partial.replication_block(&wifi).is_none()
            || partial.replication_block(&wifi).unwrap().content_hash() != v2_hash
    );

    let report = local.sync_from(&partial);
    assert_eq!(report.applied, 0);
    assert_eq!(local.cas().head(wifi.as_bytes()).unwrap(), old_head);
    assert_eq!(&*local.get(&device_a, &wifi, &fr).unwrap(), b"v1");

    // The earlier refusal did not mark the record as known: a complete peer now syncs cleanly.
    let report = local.sync_from(&peer);
    assert_eq!(
        (report.applied, report.waiting, report.invalid.len()),
        (1, 0, 0)
    );
    assert_eq!(&*local.get(&device_a, &wifi, &fr).unwrap(), b"v2");
    assert_eq!(
        local.replication_block(&wifi).unwrap().content_hash(),
        v2_hash
    );
}

#[cfg(feature = "test-support")]
#[test]
fn a_secret_store_takes_only_records_and_blocks_of_its_own_partition() {
    let mut ob = common::outbox_for(MemoryDurable::new()).unwrap();
    let (steward, st, device_a, w) = env();
    let other = steward.sibling();
    let fr = fresh(&st, 1);
    let mut store = steward.secret_store_with(&st, &[&w]);
    let good = id();
    store
        .put(
            &device_a,
            &w,
            &mut ob,
            &common::granted(st.tag()),
            &good,
            "secret",
            b"mine",
            &fr,
        )
        .unwrap();

    // The same partition name under another realm key has another tag: a peer there writes with a valid list of its own.
    let mut peer_state = other.stewardship();
    assert_eq!(st.id(), peer_state.id());
    assert_ne!(peer_state.tag(), st.tag());
    let peer_ring = other.onboard(&mut peer_state, "device-a");
    let pw = writer_key(&other.realm_id, peer_state.tag(), 1);
    let mut peer = other.secret_store_with(&peer_state, &[&pw]);
    let theirs = id();
    peer.put(
        &peer_ring,
        &pw,
        &mut ob,
        &common::granted(peer_state.tag()),
        &theirs,
        "secret",
        b"theirs",
        &fresh(&peer_state, 1),
    )
    .unwrap();

    let report = store.sync_from(&peer);
    assert_eq!(report.applied, 0);
    assert!(report
        .invalid
        .iter()
        .all(|(_, why)| *why == InvalidReason::OtherPartition));
    assert_eq!(report.invalid.len(), 1);
    assert!(store.replication_block(&theirs).is_none());
    assert_eq!(store.replication_ids(), vec![good]);
    assert_eq!(&*store.get(&device_a, &good, &fr).unwrap(), b"mine");

    // A record for this partition that names a block of another is invalid once the block is held.
    let foreign = peer.replication_block(&theirs).unwrap();
    let own_head = store.cas().head(good.as_bytes()).unwrap();
    let rec = CasUpdate::sign_as_writer(
        &w,
        st.tag(),
        *good.as_bytes(),
        own_head.rev + 1,
        1,
        2,
        &[own_head.record_hash],
        foreign.content_hash(),
    )
    .unwrap();
    assert_eq!(
        store.apply(rec, Some(&foreign)),
        ApplyOutcome::Invalid(InvalidReason::BlockHeader)
    );
    assert_eq!(store.cas().head(good.as_bytes()).unwrap(), own_head);
}

#[test]
fn reads_and_writes_fail_closed_when_the_floor_the_device_holds_is_stale() {
    let mut ob = common::outbox_for(MemoryDurable::new()).unwrap();
    let (steward, st, device_a, w) = env();
    let mut store = steward.secret_store_with(&st, &[&w]);
    let s = id();
    let fr = fresh(&st, 1);
    store
        .put(
            &device_a,
            &w,
            &mut ob,
            &common::granted(st.tag()),
            &s,
            "secret",
            b"v",
            &fr,
        )
        .unwrap();
    let d = 86_400;
    let at = |now: u64, home: bool| Freshness {
        now,
        at_home: home,
        ..fr.clone()
    };
    // A day away is fresh, a second more is not; at home the window is a week.
    for (f, ok) in [
        (at(NOW + d, false), true),
        (at(NOW + d + 1, false), false),
        (at(NOW + d + 1, true), true),
        (at(NOW + 7 * d, true), true),
        (at(NOW + 7 * d + 1, true), false),
    ] {
        assert_eq!(
            store.get(&device_a, &s, &f).is_ok(),
            ok,
            "now {} home {}",
            f.now,
            f.at_home
        );
        assert_eq!(
            store
                .put(
                    &device_a,
                    &w,
                    &mut ob,
                    &common::granted(st.tag()),
                    &s,
                    "secret",
                    b"w",
                    &f
                )
                .is_ok(),
            ok,
            "now {} home {}",
            f.now,
            f.at_home
        );
        if !ok {
            assert_eq!(
                store.get(&device_a, &s, &f).unwrap_err(),
                D1Error::StaleFloor
            );
            assert_eq!(
                store
                    .put(
                        &device_a,
                        &w,
                        &mut ob,
                        &common::granted(st.tag()),
                        &s,
                        "secret",
                        b"w",
                        &f
                    )
                    .unwrap_err(),
                D1Error::StaleFloor
            );
        }
    }
    // The ledger names an epoch this replica holds no list for: stale, however recent.
    assert_eq!(
        store.get(&device_a, &s, &fresh(&st, 2)).unwrap_err(),
        D1Error::StaleFloor
    );
    // A floor for another partition is no floor for this one.
    let mut other = fr.clone();
    other.floor.tag = PartitionTag::from_bytes([7; 16]);
    assert_eq!(
        store.get(&device_a, &s, &other).unwrap_err(),
        D1Error::StaleFloor
    );
}

#[test]
fn a_secret_that_cannot_be_opened_is_unreadable_and_never_replaced_by_another_candidate() {
    let mut ob = common::outbox_for(MemoryDurable::new()).unwrap();
    let (steward, mut st, device_a, w1) = env();
    let mut device_b = steward.onboard(&mut st, "device-b");
    let w2 = writer_key(&steward.realm_id, st.tag(), 2);
    let mut store = steward.secret_store_with(&st, &[&w1, &w2]);
    let fr = fresh(&st, 1);
    let s = id();
    store
        .put(
            &device_a,
            &w1,
            &mut ob,
            &common::granted(st.tag()),
            &s,
            "secret",
            b"base",
            &fr,
        )
        .unwrap();
    let (grants, _) = store
        .revoke_device(
            &mut st,
            &steward.realm,
            &steward.key,
            1,
            "device-b",
            &[pubkey(&w2)],
        )
        .unwrap();
    let mut device_a = device_a;
    deliver(&mut device_a, &grants);
    let fr = fresh(&st, 2);
    // A current head the removed device cannot open, and an older candidate it can: it must not fall back to the older.
    store
        .put(
            &device_a,
            &w1,
            &mut ob,
            &common::granted(st.tag()),
            &s,
            "secret",
            b"current",
            &fr,
        )
        .unwrap();
    assert!(matches!(
        store.get(&device_b, &s, &fr),
        Err(D1Error::KeyMissing(_))
    ));
    assert_eq!(&*store.get(&device_a, &s, &fr).unwrap(), b"current");
    let _ = &mut device_b;
}

// ---- revoking a device: what the call refuses, skips and returns ------------------------------------------------------

/// A store for `st` with two listed writers: `device_a`'s `wv`, and `device_b`'s `we`, who is enrolled.
fn two_writers() -> (
    Steward,
    PartitionState,
    DeviceKeyring,
    WriterKey,
    WriterKey,
    SecretStore,
) {
    let (steward, mut st, device_a, wv) = env();
    steward.onboard(&mut st, "device-b");
    let we = writer_key(&steward.realm_id, st.tag(), 2);
    let store = steward.secret_store_with(&st, &[&wv, &we]);
    (steward, st, device_a, wv, we, store)
}

#[test]
fn revoking_a_device_skips_keys_that_are_not_listed_here_and_returns_the_keys_it_removed() {
    let (steward, mut st, _device_a, wv, we, mut store) = two_writers();
    // A key that was never listed here (another partition's, say) is skipped; the one that is listed is removed.
    let elsewhere = writer_key(&steward.realm_id, st.tag(), 9);
    let (grants, removal) = store
        .revoke_device(
            &mut st,
            &steward.realm,
            &steward.key,
            1,
            "device-b",
            &[pubkey(&elsewhere), pubkey(&we)],
        )
        .unwrap();
    assert_eq!(removal.removed, vec![pubkey(&we)]);
    assert_eq!(removal.list.writers, vec![pubkey(&wv)]);
    assert_eq!(
        (grants.epoch_id, removal.list.epoch, st.epoch_id()),
        (2, 2, 2)
    );
    assert!(!st.is_enrolled("device-b"));
    assert_eq!(store.cas().floor(), Some(2));
    assert_eq!(
        store.cas().eligible_writers().iter().collect::<Vec<_>>(),
        vec![&pubkey(&wv)]
    );
}

#[test]
fn revoking_a_device_none_of_whose_keys_is_listed_is_refused_and_changes_nothing() {
    let (steward, mut st, _device_a, _wv, _we, mut store) = two_writers();
    let elsewhere = writer_key(&steward.realm_id, st.tag(), 9);
    let before = store.cas().snapshot(&[0; 16]);
    let facts = store.cas().persisted_facts();
    for keys in [vec![], vec![pubkey(&elsewhere)], vec![[0xee; 32]]] {
        let err = store
            .revoke_device(&mut st, &steward.realm, &steward.key, 1, "device-b", &keys)
            .unwrap_err();
        assert_eq!(err, D1Error::NotAWriter, "{keys:?}");
        // The epoch did not move, the device is still enrolled and nothing was added to the store.
        assert_eq!(st.epoch_id(), 1);
        assert!(st.is_enrolled("device-b"));
        assert_eq!(st.minimum_write_epoch(), 1);
        assert_eq!(store.cas().floor(), Some(1));
        assert_eq!(store.cas().snapshot(&[0; 16]), before);
        assert_eq!(store.cas().persisted_facts(), facts);
    }
}

#[test]
fn revoking_a_device_needs_the_partition_state_of_this_store_at_the_epoch_its_lists_are_at() {
    let (steward, mut st, _device_a, _wv, we, mut store) = two_writers();
    let before = store.cas().persisted_facts();
    let keys = [pubkey(&we)];

    // Another partition's state: refused, whatever its epoch.
    let mut other = steward.private("someone");
    steward.onboard(&mut other, "device-b");
    assert_ne!(other.id(), st.id());
    assert_eq!(
        store
            .revoke_device(
                &mut other,
                &steward.realm,
                &steward.key,
                1,
                "device-b",
                &keys
            )
            .unwrap_err(),
        D1Error::InvalidPartition(other.id())
    );
    assert_eq!((other.epoch_id(), other.is_enrolled("device-b")), (1, true));

    // A state that is ahead of the lists (it rotated, the lists did not): refused.
    let mut ahead = st.clone();
    ahead.rotate(&steward.realm, &steward.key, 1).unwrap();
    assert_eq!(ahead.epoch_id(), 2);
    let err = store
        .revoke_device(
            &mut ahead,
            &steward.realm,
            &steward.key,
            1,
            "device-b",
            &keys,
        )
        .unwrap_err();
    assert!(matches!(err, D1Error::InvalidPartition(_)), "{err:?}");
    assert_eq!((ahead.epoch_id(), ahead.is_enrolled("device-b")), (2, true));

    // A state that is behind the lists (they moved on without it): refused.
    let w1 = writer_key(&steward.realm_id, st.tag(), 1);
    let mut lists_ahead = steward.secret_store_with(&st, &[&w1]);
    lists_ahead
        .add_writer_list(&steward.list(&st, 2, &[&w1]))
        .unwrap();
    assert_eq!(lists_ahead.cas().floor(), Some(2));
    let err = lists_ahead
        .revoke_device(
            &mut st,
            &steward.realm,
            &steward.key,
            1,
            "device-b",
            &[pubkey(&w1)],
        )
        .unwrap_err();
    assert!(matches!(err, D1Error::InvalidPartition(_)), "{err:?}");
    assert_eq!((st.epoch_id(), st.is_enrolled("device-b")), (1, true));

    // Nothing was added to the store that refused.
    assert_eq!(store.cas().persisted_facts(), before);
    assert_eq!(store.cas().floor(), Some(1));
}

#[test]
fn revoking_a_device_under_a_certificate_that_does_not_count_here_changes_neither_the_state_nor_the_store(
) {
    let (steward, mut st, _device_a, wv, we, _) = two_writers();
    // The lists that count are signed under a second certificate (serial 2); the first (serial 1, the one the steward
    // signs with) is revoked by the realm root.
    let second = steward.sibling();
    let mut store2 = steward.secret_store(&st);
    store2.add_certificate(second.key.cert()).unwrap();
    store2
        .add_writer_list(
            &WriterList::issue(
                &second.key,
                &steward.realm_id,
                st.tag(),
                1,
                &[pubkey(&wv), pubkey(&we)],
            )
            .unwrap(),
        )
        .unwrap();
    store2.apply_revocation(&steward.revocation(1, 2)).unwrap();
    assert_eq!(store2.cas().floor(), Some(1));
    let before = store2.cas().persisted_facts();

    let err = store2
        .revoke_device(
            &mut st,
            &steward.realm,
            &steward.key,
            1,
            "device-b",
            &[pubkey(&we)],
        )
        .unwrap_err();
    assert!(matches!(err, D1Error::InvalidWriterList(_)), "{err:?}");
    // The partition state did not rotate and the device is still enrolled; the store did not keep the list.
    assert_eq!((st.epoch_id(), st.minimum_write_epoch()), (1, 1));
    assert!(st.is_enrolled("device-b"));
    assert_eq!(store2.cas().persisted_facts(), before);
    assert_eq!(store2.cas().floor(), Some(1));

    // The same call signed under the certificate that counts goes through.
    let (grants, removal) = store2
        .revoke_device(
            &mut st,
            &steward.realm,
            &second.key,
            1,
            "device-b",
            &[pubkey(&we)],
        )
        .unwrap();
    assert_eq!(
        (grants.epoch_id, st.epoch_id(), store2.cas().floor()),
        (2, 2, Some(2))
    );
    assert_eq!(removal.removed, vec![pubkey(&we)]);
}

#[test]
fn settling_a_conflict_needs_a_fresh_floor_like_every_other_read_and_write() {
    let mut ob = common::outbox_for(MemoryDurable::new()).unwrap();
    let (steward, st, device_a, w1) = env();
    let w2 = writer_key(&steward.realm_id, st.tag(), 2);
    let fr = fresh(&st, 1);
    let (mut a, mut b) = (
        steward.secret_store_with(&st, &[&w1, &w2]),
        steward.secret_store_with(&st, &[&w1, &w2]),
    );
    let wifi = id();
    a.put(
        &device_a,
        &w1,
        &mut ob,
        &common::granted(st.tag()),
        &wifi,
        "secret",
        b"v1",
        &fr,
    )
    .unwrap();
    b.sync_from(&a);
    a.put(
        &device_a,
        &w1,
        &mut ob,
        &common::granted(st.tag()),
        &wifi,
        "secret",
        b"from-a",
        &fr,
    )
    .unwrap();
    b.put(
        &device_a,
        &w2,
        &mut ob,
        &common::granted(st.tag()),
        &wifi,
        "secret",
        b"from-b",
        &fr,
    )
    .unwrap();
    a.sync_from(&b);
    let conflict = a.cas().conflicts(wifi.as_bytes());
    assert_eq!(conflict.len(), 1);
    let before = a.cas().snapshot(wifi.as_bytes());

    let d = 86_400;
    let at = |now: u64, home: bool| Freshness {
        now,
        at_home: home,
        ..fr.clone()
    };
    let mut other_partition = fr.clone();
    other_partition.floor.tag = PartitionTag::from_bytes([7; 16]);
    for stale in [
        at(NOW + d + 1, false),
        at(NOW + 7 * d + 1, true),
        fresh(&st, 2),
        other_partition,
    ] {
        assert_eq!(
            a.resolve_conflict(
                &device_a,
                &w1,
                &mut ob,
                &common::granted(st.tag()),
                &wifi,
                &conflict,
                "secret",
                b"merged",
                &stale
            )
            .unwrap_err(),
            D1Error::StaleFloor
        );
        assert_eq!(a.cas().snapshot(wifi.as_bytes()), before);
    }
    // The same call with a floor that is fresh settles it (a day away is still inside the window).
    a.resolve_conflict(
        &device_a,
        &w1,
        &mut ob,
        &common::granted(st.tag()),
        &wifi,
        &conflict,
        "secret",
        b"merged",
        &at(NOW + d, false),
    )
    .unwrap();
    assert!(a.cas().conflicts(wifi.as_bytes()).is_empty());
}

#[test]
fn revoking_a_device_when_a_live_list_for_a_later_epoch_is_held_changes_neither_the_state_nor_the_store(
) {
    let (steward, mut st, _device_a, wv, we, mut store) = two_writers();
    // The list for epoch 3 is held, the one for epoch 2 is not: the next epoch's list would move the floor to 3.
    store
        .add_writer_list(&steward.list(&st, 3, &[&wv, &we]))
        .unwrap();
    assert_eq!(store.cas().floor(), Some(1));
    let before = store.cas().persisted_facts();
    let err = store
        .revoke_device(
            &mut st,
            &steward.realm,
            &steward.key,
            1,
            "device-b",
            &[pubkey(&we)],
        )
        .unwrap_err();
    assert!(matches!(err, D1Error::InvalidWriterList(_)), "{err:?}");
    assert_eq!((st.epoch_id(), st.minimum_write_epoch()), (1, 1));
    assert!(st.is_enrolled("device-b"));
    assert_eq!(store.cas().persisted_facts(), before);
    assert_eq!(store.cas().floor(), Some(1));
}

#[test]
fn a_secret_store_serves_one_partition_and_revoking_a_device_never_touches_another() {
    let (steward, mut st, _device_a, wv, we, mut store) = two_writers();
    // A CAS store of another partition is refused when the secret store is made.
    let other = steward.private("someone");
    let foreign = CasMutableStore::new(*other.tag(), steward.certs());
    assert!(matches!(
        SecretStore::with_cas(&st, foreign).err(),
        Some(D1Error::InvalidPartition(_))
    ));
    assert!(SecretStore::with_cas(&st, CasMutableStore::new(*st.tag(), steward.certs())).is_ok());
    // The same partition name under another realm key is another tag: its state is not this store's.
    let mut sibling_state = steward.sibling().stewardship();
    steward.onboard(&mut sibling_state, "device-b");
    assert_eq!(sibling_state.id(), st.id());
    assert_ne!(sibling_state.tag(), st.tag());
    let before = store.cas().persisted_facts();
    let err = store
        .revoke_device(
            &mut sibling_state,
            &steward.realm,
            &steward.key,
            1,
            "device-b",
            &[pubkey(&we)],
        )
        .unwrap_err();
    assert!(matches!(err, D1Error::InvalidPartition(_)), "{err:?}");
    assert_eq!(
        (
            sibling_state.epoch_id(),
            sibling_state.is_enrolled("device-b")
        ),
        (1, true)
    );
    assert_eq!(store.cas().persisted_facts(), before);
    assert_eq!(store.cas().floor(), Some(1));
    let _ = (&mut st, wv);
}

#[test]
fn the_block_and_the_ids_of_secrets_are_handed_out_only_for_a_fresh_floor() {
    let mut ob = common::outbox_for(MemoryDurable::new()).unwrap();
    let (steward, st, device_a, w) = env();
    let mut store = steward.secret_store_with(&st, &[&w]);
    let s = id();
    let fr = fresh(&st, 1);
    store
        .put(
            &device_a,
            &w,
            &mut ob,
            &common::granted(st.tag()),
            &s,
            "secret",
            b"v",
            &fr,
        )
        .unwrap();
    let d = 86_400;
    let stale = Freshness {
        now: NOW + d + 1,
        at_home: false,
        ..fr.clone()
    };
    let mut other = fr.clone();
    other.floor.tag = PartitionTag::from_bytes([7; 16]);
    for f in [&stale, &other, &fresh(&st, 2)] {
        assert_eq!(store.block(&s, f).unwrap_err(), D1Error::StaleFloor);
        assert_eq!(store.ids(f).unwrap_err(), D1Error::StaleFloor);
    }
    assert_eq!(store.ids(&fr).unwrap(), vec![s]);
    let block = store.block(&s, &fr).unwrap().unwrap();
    assert!(
        device_a.open(&block).unwrap().ends_with(b"v"),
        "the block holds a name and the value"
    );
    assert_eq!(store.block(&id(), &fr).unwrap(), None);
    // The ungated accessors are for replication and say the same where nothing is withheld.
    assert_eq!(store.replication_ids(), vec![s]);
    assert_eq!(
        store.replication_block(&s).unwrap().content_hash(),
        block.content_hash()
    );
}

// ---- names: inside the sealed value, found through a local index ---------------------------------------------------------

/// Every byte this replica would hand to a custodian or a peer or write to disk, as separate pieces: the signed records,
/// the blocks, the keys of the records, the writer lists and the certificates.
fn everything_stored(store: &SecretStore) -> Vec<Vec<u8>> {
    let mut pieces = Vec::new();
    for facts in [store.cas().offered_facts(), store.cas().persisted_facts()] {
        for r in &facts.records {
            pieces.push(r.to_bytes());
            pieces.push(r.key_id.to_vec());
        }
        for (address, bytes) in &facts.blocks {
            pieces.push(address.to_vec());
            pieces.push(bytes.clone());
        }
        pieces.extend(facts.lists.iter().map(|l| l.to_bytes()));
        pieces.extend(facts.certificates.iter().map(|c| c.to_bytes().to_vec()));
        pieces.extend(facts.revocations.iter().map(|r| r.to_bytes().to_vec()));
    }
    pieces
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn scanning_every_stored_byte_finds_no_secret_name() {
    let mut ob = common::outbox_for(MemoryDurable::new()).unwrap();
    let (steward, st, device_a, w) = env();
    let mut store = steward.secret_store_with(&st, &[&w]);
    let fr = fresh(&st, 1);
    let names = ["bank-login-7f3a9c", "wifi-home-9d21e4", "名前-secret-ключ"];
    let mut ids = Vec::new();
    for (i, name) in names.iter().enumerate() {
        let (sid, _) = store
            .create(
                &device_a,
                &w,
                &mut ob,
                &common::granted(st.tag()),
                name,
                format!("value-{i}-q8w2").as_bytes(),
                &fr,
            )
            .unwrap();
        ids.push(sid);
    }
    // Updating a secret keeps its name inside too.
    store
        .put(
            &device_a,
            &w,
            &mut ob,
            &common::granted(st.tag()),
            &ids[0],
            names[0],
            b"value-0-new-k4m1",
            &fr,
        )
        .unwrap();
    let pieces = everything_stored(&store);
    assert!(pieces.len() >= 8, "there is something to scan");
    let mut needles: Vec<Vec<u8>> = names.iter().map(|n| n.as_bytes().to_vec()).collect();
    for n in names {
        needles.push(hex::encode(n).into_bytes());
        needles.push(n.to_uppercase().into_bytes());
    }
    // Fragments of the names too, so that a name split across a boundary would still show.
    needles.extend([
        b"bank-login".to_vec(),
        b"wifi-home".to_vec(),
        b"7f3a9c".to_vec(),
    ]);
    for piece in &pieces {
        for needle in &needles {
            assert!(
                !contains(piece, needle),
                "{:?} is in stored bytes",
                String::from_utf8_lossy(needle)
            );
        }
        assert!(!contains(piece, b"value-"), "a value is in stored bytes");
    }
    // The scan is able to find a name: the device that opens the block reads it, and a plaintext envelope holds it.
    let block = store.replication_block(&ids[1]).unwrap();
    let opened = device_a.open(&block).unwrap();
    assert!(contains(&opened, names[1].as_bytes()));
    assert_eq!(
        store.get_secret(&device_a, &ids[1], &fr).unwrap().name,
        names[1]
    );
    // The ids are random, so they say nothing about the names either.
    for (sid, name) in ids.iter().zip(names) {
        assert_ne!(
            sid.as_bytes()[..],
            blake3::hash(name.as_bytes()).as_bytes()[..16]
        );
        assert_ne!(sid.to_hex().as_bytes(), hex::encode(name).as_bytes());
    }
    let (again, _) = store
        .create(
            &device_a,
            &w,
            &mut ob,
            &common::granted(st.tag()),
            names[0],
            b"x",
            &fr,
        )
        .unwrap();
    assert_ne!(
        again, ids[0],
        "a name makes no id: the same name twice is two ids"
    );
}

#[test]
fn the_local_index_finds_names_and_is_rebuilt_from_the_heads() {
    let mut ob = common::outbox_for(MemoryDurable::new()).unwrap();
    let (steward, st, device_a, w) = env();
    let w2 = writer_key(&steward.realm_id, st.tag(), 2);
    let fr = fresh(&st, 1);
    let (mut a, mut b) = (
        steward.secret_store_with(&st, &[&w, &w2]),
        steward.secret_store_with(&st, &[&w, &w2]),
    );
    let (wifi, _) = a
        .create(
            &device_a,
            &w,
            &mut ob,
            &common::granted(st.tag()),
            "wifi",
            b"hunter2",
            &fr,
        )
        .unwrap();
    assert_eq!(a.find("wifi"), vec![wifi]);
    assert_eq!(a.name_of(&wifi), Some("wifi"));
    assert_eq!(a.find("bank"), vec![]);
    // The same name created on two devices that are apart is two ids; the index lists both, in id order.
    let (wifi2, _) = b
        .create(
            &device_a,
            &w2,
            &mut ob,
            &common::granted(st.tag()),
            "wifi",
            b"other",
            &fr,
        )
        .unwrap();
    assert_ne!(wifi, wifi2);
    a.sync_from(&b);
    // `a` has not read `wifi2` yet: the index is a cache of what this device wrote or read.
    assert_eq!(a.find("wifi"), vec![wifi]);
    let report = a.rebuild_index(&device_a, &fr).unwrap();
    assert_eq!((report.indexed, report.unreadable.len()), (2, 0));
    let mut both = vec![wifi, wifi2];
    both.sort();
    assert_eq!(a.find("wifi"), both);
    // A new name for a secret moves it in the index.
    a.put(
        &device_a,
        &w,
        &mut ob,
        &common::granted(st.tag()),
        &wifi,
        "wifi-home",
        b"hunter3",
        &fr,
    )
    .unwrap();
    assert_eq!(a.find("wifi"), vec![wifi2]);
    assert_eq!(a.find("wifi-home"), vec![wifi]);
    assert_eq!(a.name_of(&wifi), Some("wifi-home"));
    // Reading a secret records its name; a replica that only synced finds nothing until it reads or rebuilds.
    b.sync_from(&a);
    assert_eq!(b.find("wifi-home"), vec![]);
    assert_eq!(
        b.get_secret(&device_a, &wifi, &fr).unwrap().name,
        "wifi-home"
    );
    assert_eq!(b.find("wifi-home"), vec![wifi]);
    // A rebuild replaces the index: an entry that is no longer true goes.
    let report = b.rebuild_index(&device_a, &fr).unwrap();
    assert_eq!(report.indexed, 2);
    assert_eq!(b.find("wifi"), vec![wifi2]);
    // A secret whose head the device cannot open is left out and reported.
    let outsider = steward.keyring(DeviceSealKey::generate().unwrap());
    let report = b.rebuild_index(&outsider, &fr).unwrap();
    assert_eq!((report.indexed, report.unreadable.len()), (0, 2));
    assert_eq!(b.find("wifi-home"), vec![]);
    // A stale floor is refused.
    let mut stale = fr.clone();
    stale.now += 8 * 86_400;
    assert_eq!(
        b.rebuild_index(&device_a, &stale).unwrap_err(),
        D1Error::StaleFloor
    );
}

#[test]
fn a_name_is_one_to_one_hundred_and_twenty_eight_bytes_and_nothing_is_written_for_another() {
    let mut ob = common::outbox_for(MemoryDurable::new()).unwrap();
    let (steward, st, device_a, w) = env();
    let mut store = steward.secret_store_with(&st, &[&w]);
    let fr = fresh(&st, 1);
    let before = store.cas().persisted_facts();
    for bad in ["".to_string(), "x".repeat(129), "é".repeat(65)] {
        let err = store
            .create(
                &device_a,
                &w,
                &mut ob,
                &common::granted(st.tag()),
                &bad,
                b"v",
                &fr,
            )
            .unwrap_err();
        assert!(
            matches!(err, D1Error::InvalidSecretName(_)),
            "{} bytes: {err:?}",
            bad.len()
        );
    }
    assert_eq!(store.cas().persisted_facts(), before);
    let longest = "x".repeat(128);
    let (id, _) = store
        .create(
            &device_a,
            &w,
            &mut ob,
            &common::granted(st.tag()),
            &longest,
            b"v",
            &fr,
        )
        .unwrap();
    assert!(store
        .create(
            &device_a,
            &w,
            &mut ob,
            &common::granted(st.tag()),
            &"é".repeat(64),
            b"v",
            &fr
        )
        .is_ok());
    // A name of the longest length is read back as it was written.
    let got = store.get_secret(&device_a, &id, &fr).unwrap();
    assert_eq!(got.name, longest);
}

#[cfg(feature = "test-support")]
#[test]
fn a_block_that_is_not_a_well_formed_secret_is_refused_when_read() {
    let mut ob = common::outbox_for(MemoryDurable::new()).unwrap();
    let (steward, st, device_a, w) = env();
    let mut store = steward.secret_store_with(&st, &[&w]);
    let fr = fresh(&st, 1);
    let tag = *st.tag();
    let mut too_long = vec![1u8, 0, 129];
    too_long.extend(std::iter::repeat_n(b'n', 129));
    too_long.extend_from_slice(b"VALUE");
    let wrongs: [&[u8]; 6] = [
        b"hunter2",
        b"\x02\x00\x04nameVALUE",
        b"\x01\x00\x00VALUE",
        b"\x01\x00\x05ab",
        b"\x01\x00\x02\xff\xfeVALUE",
        &too_long,
    ];
    for plain in wrongs {
        let sid = id();
        let block = device_a.seal_for_tag(&tag, 1, plain).unwrap();
        let rec = CasUpdate::sign_as_writer(
            &w,
            &tag,
            *sid.as_bytes(),
            1,
            1,
            1,
            &[],
            block.content_hash(),
        )
        .unwrap();
        assert_eq!(store.apply(rec, Some(&block)), ApplyOutcome::Applied);
        let err = store.get(&device_a, &sid, &fr).unwrap_err();
        assert!(
            matches!(err, D1Error::MalformedSecret(_)),
            "{plain:?}: {err:?}"
        );
    }
    // A value that is empty is a value.
    let (sid, _) = store
        .create(
            &device_a,
            &w,
            &mut ob,
            &common::granted(st.tag()),
            "empty",
            b"",
            &fr,
        )
        .unwrap();
    assert_eq!(&*store.get(&device_a, &sid, &fr).unwrap(), b"");
}
