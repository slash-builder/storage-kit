//! The device's write counter and signed writes: a `wseq` is never signed twice and never skipped, whatever fails or
//! crashes; a retry re-sends the persisted bytes; damaged state is an error.

mod common;

use common::{fresh, writer_key, Steward};
use std::collections::BTreeMap;
use storage_kit::d1::*;

const KEY: [u8; KEY_ID_LEN] = [0x4b; KEY_ID_LEN];

struct Device {
    steward: Steward,
    st: PartitionState,
    ring: DeviceKeyring,
    w: WriterKey,
    /// The unit's secrets, with writer generation 0 recorded for the partition.
    unit: DeviceSecrets,
}

fn device() -> Device {
    let steward = Steward::new();
    let mut st = steward.stewardship();
    let ring = steward.onboard(&mut st, "device-a");
    let w = writer_key(&steward.realm_id, st.tag(), 1);
    let unit = common::granted(st.tag());
    Device {
        steward,
        st,
        ring,
        w,
        unit,
    }
}

impl Device {
    /// A CAS store that lists the device's writer key.
    fn store(&self) -> CasMutableStore {
        let mut s = CasMutableStore::new(*self.st.tag(), self.steward.certs());
        s.add_list(&self.steward.list(&self.st, 1, &[&self.w]))
            .unwrap();
        s
    }

    fn block(&self, n: u64) -> D1Block {
        self.ring
            .seal_for_tag(self.st.tag(), 1, format!("value {n}").as_bytes())
            .unwrap()
    }

    fn wp(&self) -> [u8; 32] {
        self.w.public().to_bytes()
    }
}

/// Note a record that was handed out or published: there is exactly one for each `wseq`.
fn expose(w: &SignedWrite, exposed: &mut BTreeMap<u64, [u8; 32]>) {
    let known = exposed.entry(w.record.wseq).or_insert(w.record_hash());
    assert_eq!(
        *known,
        w.record_hash(),
        "wseq {} was signed twice",
        w.record.wseq
    );
}

/// Publish everything the outbox holds, byte for byte, and forget it.
fn flush(
    outbox: &mut Outbox<MemoryDurable>,
    peer: &mut CasMutableStore,
    exposed: &mut BTreeMap<u64, [u8; 32]>,
) -> D1Result<()> {
    let queue = outbox.unpublished().to_vec();
    for u in &queue {
        expose(u, exposed);
        publish(peer, u);
    }
    let hashes: Vec<_> = queue.iter().map(SignedWrite::record_hash).collect();
    outbox.mark_published(&hashes).map(|_| ())
}

/// What a peer holds: the writes that reached it.
fn publish(peer: &mut CasMutableStore, w: &SignedWrite) {
    peer.apply_with_block(w.record.clone(), &w.block);
}

#[test]
fn a_write_is_signed_once_and_made_durable_with_its_counter_before_it_is_handed_out() {
    let d = device();
    let disk = MemoryDurable::new();
    let mut outbox = common::outbox_for(disk.clone()).unwrap();
    let mut store = d.store();
    let mut made = Vec::new();
    for n in 1..=3u64 {
        let w = outbox
            .sign_write(&d.unit, &mut store, &d.w, KEY, &d.block(n))
            .unwrap();
        assert_eq!(w.record.wseq, n);
        // What was handed out is what the disk holds, and the counter covers it.
        let reopened = common::outbox_for(disk.clone()).unwrap();
        assert_eq!(reopened.counter(&d.wp(), &KEY), n);
        assert_eq!(reopened.unpublished().last(), Some(&w));
        made.push(w);
    }
    assert_eq!(outbox.unpublished(), &made[..]);
    assert_eq!(store.own_latest_wseq(&KEY, &d.wp()), 3);
    // One write for the empty state when the outbox was made, and one for each signed write.
    assert_eq!(disk.writes(), 4);
    // A retry re-sends the same bytes, as many times as it is asked.
    let first = outbox.unpublished().to_vec();
    let again = outbox.unpublished().to_vec();
    assert_eq!(first, again);
    assert_eq!(first[1].record.to_bytes(), made[1].record.to_bytes());
    assert_eq!(first[1].block, made[1].block);
    // Publishing forgets the bytes and keeps the counter.
    assert_eq!(outbox.mark_published(&[made[0].record_hash()]).unwrap(), 1);
    assert_eq!(outbox.mark_published(&[made[0].record_hash()]).unwrap(), 0);
    assert_eq!(outbox.unpublished(), &made[1..]);
    let reopened = common::outbox_for(disk.clone()).unwrap();
    assert_eq!(reopened.counter(&d.wp(), &KEY), 3);
    assert_eq!(reopened.unpublished(), &made[1..]);
    // Another key of the same writer has a counter of its own.
    assert_eq!(outbox.counter(&d.wp(), &[9; KEY_ID_LEN]), 0);
}

#[test]
fn a_persist_that_fails_hands_nothing_out_signs_nothing_that_stays_and_leaves_no_gap() {
    for land_anyway in [false, true] {
        let d = device();
        let disk = MemoryDurable::new();
        let mut outbox = common::outbox_for(disk.clone()).unwrap();
        let mut store = d.store();
        let first = outbox
            .sign_write(&d.unit, &mut store, &d.w, KEY, &d.block(1))
            .unwrap();
        disk.fail_in(0, land_anyway);
        let before = disk.bytes();
        let err = outbox
            .sign_write(&d.unit, &mut store, &d.w, KEY, &d.block(2))
            .unwrap_err();
        assert!(matches!(err, D1Error::Durable(_)), "{err:?}");
        // Nothing was stored or counted here, and nothing was handed out.
        assert_eq!(outbox.counter(&d.wp(), &KEY), 1);
        assert_eq!(outbox.unpublished(), std::slice::from_ref(&first));
        assert_eq!(store.own_latest_wseq(&KEY, &d.wp()), 1);
        if land_anyway {
            assert_ne!(
                disk.bytes(),
                before,
                "the bytes landed and the confirmation was lost"
            );
            // A restart finds that write: the record is signed once, and is published from the disk.
            let mut restarted = common::outbox_for(disk.clone()).unwrap();
            assert_eq!(restarted.counter(&d.wp(), &KEY), 2);
            assert_eq!(restarted.unpublished().len(), 2);
            let mut fresh_store = d.store();
            let err = restarted
                .sign_write(&d.unit, &mut fresh_store, &d.w, KEY, &d.block(3))
                .unwrap_err();
            assert_eq!(err, D1Error::WriterBehind { held: 0, signed: 2 });
            assert_eq!(restarted.restore_into(&mut fresh_store), 2);
            let third = restarted
                .sign_write(&d.unit, &mut fresh_store, &d.w, KEY, &d.block(3))
                .unwrap();
            assert_eq!(
                third.record.wseq, 3,
                "wseq 2 is the one that was on the disk"
            );
            assert_eq!(restarted.unpublished()[1].record.wseq, 2);
        } else {
            assert_eq!(disk.bytes(), before);
            // The next write signs the number the failed one was going to take: nothing escaped, so there is no gap.
            let second = outbox
                .sign_write(&d.unit, &mut store, &d.w, KEY, &d.block(2))
                .unwrap();
            assert_eq!(second.record.wseq, 2);
            assert_eq!(second.record.parents.len(), 1);
        }
    }
}

#[test]
fn a_restart_with_a_store_that_lost_the_devices_records_never_signs_a_wseq_again() {
    let d = device();
    let disk = MemoryDurable::new();
    let mut peer = d.store();
    let mut outbox = common::outbox_for(disk.clone()).unwrap();
    let mut store = d.store();
    let mut made = Vec::new();
    for n in 1..=3u64 {
        made.push(
            outbox
                .sign_write(&d.unit, &mut store, &d.w, KEY, &d.block(n))
                .unwrap(),
        );
    }
    // The first two reached a peer and were marked published; the third did not leave.
    for w in &made[..2] {
        publish(&mut peer, w);
    }
    outbox
        .mark_published(&[made[0].record_hash(), made[1].record_hash()])
        .unwrap();
    drop((outbox, store));

    // The device restarts with an empty store: it must not write wseq 1 again, and must not guess.
    let mut outbox = common::outbox_for(disk.clone()).unwrap();
    let mut store = d.store();
    let on_disk = disk.bytes();
    let err = outbox
        .sign_write(&d.unit, &mut store, &d.w, KEY, &d.block(4))
        .unwrap_err();
    assert_eq!(err, D1Error::WriterBehind { held: 0, signed: 3 });
    assert_eq!(disk.bytes(), on_disk, "nothing was signed or made durable");
    // The unpublished write goes back in, but it waits for its parents: still behind.
    assert_eq!(outbox.restore_into(&mut store), 0);
    assert_eq!(
        outbox
            .sign_write(&d.unit, &mut store, &d.w, KEY, &d.block(4))
            .unwrap_err(),
        D1Error::WriterBehind { held: 0, signed: 3 }
    );
    // The published ones come back from the peer; the waiting one is then stored, and the chain continues at 4.
    store.sync_from(&peer);
    assert_eq!(store.own_latest_wseq(&KEY, &d.wp()), 3);
    let fourth = outbox
        .sign_write(&d.unit, &mut store, &d.w, KEY, &d.block(4))
        .unwrap();
    assert_eq!(fourth.record.wseq, 4);
    assert_eq!(fourth.record.parents.len(), 1);
    assert!(fourth.record.parents.contains(&made[2].record_hash()));
    assert_eq!(outbox.counter(&d.wp(), &KEY), 4);
}

#[test]
fn a_crash_at_any_write_signs_no_wseq_twice_leaves_no_gap_and_the_writes_reach_the_peer_intact() {
    let writes = 5u64;
    for crash_at in 0..(2 * writes as usize + 2) {
        for land_anyway in [false, true] {
            let d = device();
            let disk = MemoryDurable::new();
            let mut peer = d.store();
            // Every record that was ever handed out or published, by wseq: there is exactly one for each.
            let mut exposed: BTreeMap<u64, [u8; 32]> = BTreeMap::new();
            let mut outbox = common::outbox_for(disk.clone()).unwrap();
            let mut store = d.store();
            disk.fail_in(crash_at, land_anyway);
            let mut attempts = 0;
            while outbox.counter(&d.wp(), &KEY) < writes {
                attempts += 1;
                assert!(attempts < 40, "no progress");
                let n = outbox.counter(&d.wp(), &KEY) + 1;
                let step = outbox
                    .sign_write(&d.unit, &mut store, &d.w, KEY, &d.block(n))
                    .and_then(|w| {
                        expose(&w, &mut exposed);
                        flush(&mut outbox, &mut peer, &mut exposed)
                    });
                if step.is_err() {
                    // The process dies and restarts: state from the disk, a store rebuilt from the peer and from the
                    // unpublished writes on the disk, whose bytes are what is published.
                    outbox = common::outbox_for(disk.clone()).unwrap();
                    store = d.store();
                    store.sync_from(&peer);
                    outbox.restore_into(&mut store);
                    flush(&mut outbox, &mut peer, &mut exposed).unwrap();
                    store.sync_from(&peer);
                }
            }
            let held: Vec<u64> = peer
                .stored(&KEY)
                .map(|r| r.wseq)
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            assert_eq!(
                held,
                (1..=writes).collect::<Vec<_>>(),
                "crash at {crash_at}, landing {land_anyway}: a chain with no gap and no repeat"
            );
            assert_eq!(
                peer.stored(&KEY).count() as u64,
                writes,
                "one record for each wseq"
            );
            assert!(peer.conflicts(&KEY).is_empty());
            assert!(peer.banned(&KEY).is_empty());
        }
    }
}

#[test]
fn damaged_state_is_an_error_and_never_an_empty_outbox() {
    let d = device();
    let disk = MemoryDurable::new();
    let mut outbox = common::outbox_for(disk.clone()).unwrap();
    let mut store = d.store();
    for n in 1..=2u64 {
        outbox
            .sign_write(&d.unit, &mut store, &d.w, KEY, &d.block(n))
            .unwrap();
    }
    let good = disk.bytes().unwrap();
    // The bytes as they are open; nothing stored opens as a new outbox.
    assert!(common::outbox_for(disk.clone()).is_ok());
    assert_eq!(
        common::outbox_for(MemoryDurable::new())
            .unwrap()
            .drafts_len(),
        0
    );
    let bad = |bytes: Vec<u8>| {
        let broken = MemoryDurable::new();
        broken.put_raw(bytes);
        common::outbox_for(broken).err()
    };
    // Every truncation, and one byte more.
    for cut in 0..good.len() {
        assert!(
            matches!(
                bad(good[..cut].to_vec()),
                Some(
                    D1Error::InvalidOutbox(_)
                        | D1Error::MalformedRecord(_)
                        | D1Error::MalformedBlock(_)
                )
            ),
            "cut at {cut}"
        );
    }
    let mut longer = good.clone();
    longer.push(0);
    assert!(matches!(bad(longer), Some(D1Error::InvalidOutbox(_))));
    // A flipped byte in the magic, and garbage.
    let mut other = good.clone();
    other[3] ^= 1;
    assert!(matches!(bad(other), Some(D1Error::InvalidOutbox(_))));
    assert!(matches!(
        bad(vec![1, 2, 3]),
        Some(D1Error::InvalidOutbox(_))
    ));
    // A counter below a record it holds would let the counter start again below what was signed.
    let mut lowered = good.clone();
    let counter_at = b"benixos-d1 outbox v4\0".len() + 16 + 4 + 32 + KEY_ID_LEN;
    lowered[counter_at..counter_at + 8].copy_from_slice(&1u64.to_be_bytes());
    assert!(matches!(bad(lowered), Some(D1Error::InvalidOutbox(_))));
    // A block that is not the record's.
    let mut swapped = good.clone();
    let block = outbox.unpublished().last().unwrap().block.clone();
    let at = swapped
        .windows(block.len())
        .position(|w| w == &block[..])
        .expect("the block is in the state");
    swapped[at + block.len() - 1] ^= 1;
    assert!(bad(swapped).is_some());
}

#[test]
fn the_outbox_is_bounded_in_unpublished_writes_and_in_counters() {
    let d = device();
    let mut outbox = common::outbox_with_limits(2, 1, usize::MAX);
    let mut store = d.store();
    for n in 1..=2u64 {
        outbox
            .sign_write(&d.unit, &mut store, &d.w, KEY, &d.block(n))
            .unwrap();
    }
    let err = outbox
        .sign_write(&d.unit, &mut store, &d.w, KEY, &d.block(3))
        .unwrap_err();
    assert!(matches!(err, D1Error::TooLarge(_)), "{err:?}");
    assert_eq!(outbox.counter(&d.wp(), &KEY), 2);
    // Publishing makes room again.
    let hashes: Vec<_> = outbox
        .unpublished()
        .iter()
        .map(|u| u.record_hash())
        .collect();
    outbox.mark_published(&hashes).unwrap();
    outbox
        .sign_write(&d.unit, &mut store, &d.w, KEY, &d.block(3))
        .unwrap();
    // A second key needs a second counter, and only one is allowed.
    let err = outbox
        .sign_write(&d.unit, &mut store, &d.w, [8; KEY_ID_LEN], &d.block(4))
        .unwrap_err();
    assert!(matches!(err, D1Error::TooLarge(_)), "{err:?}");
    // The limits only go down.
    let big = common::outbox_with_limits(usize::MAX, usize::MAX, usize::MAX);
    assert!(big.counter(&d.wp(), &KEY) == 0);
    let _ = fresh(&d.st, 1);
}

#[test]
fn the_limits_of_an_outbox_are_these_numbers_and_a_full_one_reopens() {
    assert_eq!(MAX_UNPUBLISHED, 1024);
    assert_eq!(MAX_COUNTERS, 4096);
    assert_eq!(MAX_DRAFTS, 1024);
    assert_eq!(MAX_DRAFT_VALUE, 1024 * 1024);
    assert_eq!(MAX_RESTORES, 1024);
    // As many unpublished writes as are allowed reopen, and one more is refused.
    let d = device();
    let disk = MemoryDurable::new();
    let mut outbox = common::outbox_for(disk.clone()).unwrap();
    let mut store = d.store();
    let block = d.block(1);
    for _ in 0..MAX_UNPUBLISHED {
        outbox
            .sign_write(&d.unit, &mut store, &d.w, KEY, &block)
            .unwrap();
    }
    let err = outbox
        .sign_write(&d.unit, &mut store, &d.w, KEY, &block)
        .unwrap_err();
    assert!(matches!(err, D1Error::TooLarge(_)), "{err:?}");
    let reopened = common::outbox_for(disk).unwrap();
    assert_eq!(reopened.unpublished().len(), MAX_UNPUBLISHED);
    // As many counters, and as many restores, as are allowed are read back, and one more is not.
    let writer = |i: u32| {
        let mut w = [0u8; 32];
        w[..4].copy_from_slice(&i.to_be_bytes());
        w
    };
    let counters: Vec<_> = (0..MAX_COUNTERS as u32)
        .map(|i| (writer(i), KEY, 1u64))
        .collect();
    assert!(open_error(state_bytes(&counters, &[])).is_none());
    let restores: Vec<_> = (0..MAX_RESTORES as u32)
        .map(|i| {
            let mut t = [0u8; PARTITION_TAG_LEN];
            t[..4].copy_from_slice(&i.to_be_bytes());
            (t, [1u8; RESTORE_NONCE_LEN])
        })
        .collect();
    assert!(open_error(state_bytes_with_restores(&[], &[], &restores)).is_none());
}

#[test]
fn publishing_nothing_writes_nothing_and_a_file_that_cannot_be_read_is_not_an_empty_outbox() {
    let d = device();
    let disk = MemoryDurable::new();
    let mut outbox = common::outbox_for(disk.clone()).unwrap();
    let mut store = d.store();
    outbox
        .sign_write(&d.unit, &mut store, &d.w, KEY, &d.block(1))
        .unwrap();
    let writes = disk.writes();
    assert_eq!(outbox.mark_published(&[[9u8; 32]]).unwrap(), 0);
    assert_eq!(outbox.mark_published(&[]).unwrap(), 0);
    assert_eq!(disk.writes(), writes);
    assert_eq!(outbox.unpublished().len(), 1);
    // A path that cannot be read as a file (a directory) is an error, not a state that was never written.
    let dir = tempfile::tempdir().unwrap();
    let opened = FileDurable::open(dir.path()).unwrap();
    assert!(matches!(opened.load(), Err(D1Error::Durable(_))));
    let err = common::outbox_for(opened).expect_err("an error");
    assert!(matches!(err, D1Error::Durable(_)), "{err:?}");
}

#[test]
fn a_file_holds_the_state_replaced_whole_and_one_holder_at_a_time() {
    let d = device();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("outbox.bin");
    let mut store = d.store();
    {
        let disk = FileDurable::open(&path).unwrap();
        // A second holder of the same file is refused while the first lives.
        assert!(matches!(
            FileDurable::open(&path).err(),
            Some(D1Error::Durable(_))
        ));
        let mut outbox = common::outbox_for(disk).unwrap();
        outbox
            .sign_write(&d.unit, &mut store, &d.w, KEY, &d.block(1))
            .unwrap();
        outbox
            .sign_write(&d.unit, &mut store, &d.w, KEY, &d.block(2))
            .unwrap();
    }
    // No temporary file is left, and the state survives the holder.
    let mut names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, vec!["outbox.bin", "outbox.bin.lock"]);
    let outbox = common::outbox_for(FileDurable::open(&path).unwrap()).unwrap();
    assert_eq!(outbox.counter(&d.wp(), &KEY), 2);
    assert_eq!(outbox.unpublished().len(), 2);
    // A damaged file is an error.
    drop(outbox);
    std::fs::write(&path, b"not an outbox").unwrap();
    assert!(common::outbox_for(FileDurable::open(&path).unwrap()).is_err());
}

/// State bytes built by hand: counters `(writer, key, wseq)` and signed writes `(record bytes, block bytes)`, and no restores.
fn state_bytes(
    counters: &[([u8; 32], [u8; KEY_ID_LEN], u64)],
    signed: &[(Vec<u8>, Vec<u8>)],
) -> Vec<u8> {
    state_bytes_with_restores(counters, signed, &[])
}

/// As [`state_bytes`], with outstanding restores `(partition tag, nonce)`.
fn state_bytes_with_restores(
    counters: &[([u8; 32], [u8; KEY_ID_LEN], u64)],
    signed: &[(Vec<u8>, Vec<u8>)],
    restores: &[([u8; PARTITION_TAG_LEN], [u8; RESTORE_NONCE_LEN])],
) -> Vec<u8> {
    let mut out = b"benixos-d1 outbox v4\0".to_vec();
    out.extend_from_slice(&common::TEST_UNIT_ID);
    out.extend_from_slice(&(counters.len() as u32).to_be_bytes());
    for (w, k, n) in counters {
        out.extend_from_slice(w);
        out.extend_from_slice(k);
        out.extend_from_slice(&n.to_be_bytes());
    }
    out.extend_from_slice(&(signed.len() as u32).to_be_bytes());
    for (r, b) in signed {
        out.extend_from_slice(&(r.len() as u32).to_be_bytes());
        out.extend_from_slice(r);
        out.extend_from_slice(&(b.len() as u32).to_be_bytes());
        out.extend_from_slice(b);
    }
    out.extend_from_slice(&(restores.len() as u32).to_be_bytes());
    for (t, n) in restores {
        out.extend_from_slice(t);
        out.extend_from_slice(n);
    }
    // No restore required, no partition restored, no partition signed in.
    out.push(0);
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out
}

fn open_error(bytes: Vec<u8>) -> Option<D1Error> {
    let disk = MemoryDurable::new();
    disk.put_raw(bytes);
    common::outbox_for(disk).err()
}

#[test]
fn the_state_a_file_may_hold_is_checked_entry_by_entry() {
    let d = device();
    let (a, b) = ([1u8; 32], [2u8; 32]);
    let k = [3u8; KEY_ID_LEN];
    // Counters must be in strictly ascending order, so none is twice and none is out of place.
    assert!(open_error(state_bytes(&[(a, k, 1), (b, k, 1)], &[])).is_none());
    for counters in [vec![(a, k, 1), (a, k, 2)], vec![(b, k, 1), (a, k, 1)]] {
        let e = open_error(state_bytes(&counters, &[])).unwrap();
        assert!(e.to_string().contains("out of order"), "{e}");
    }
    // The counts are bounded before anything is read.
    let mut too_many_counters = b"benixos-d1 outbox v4\0".to_vec();
    too_many_counters.extend_from_slice(&common::TEST_UNIT_ID);
    too_many_counters.extend_from_slice(&(MAX_COUNTERS as u32 + 1).to_be_bytes());
    let e = open_error(too_many_counters).unwrap();
    assert!(e.to_string().contains("too many counters"), "{e}");
    let mut too_many_writes = state_bytes(&[], &[]);
    let at = too_many_writes.len() - 8 - 9;
    too_many_writes[at..at + 4].copy_from_slice(&(MAX_UNPUBLISHED as u32 + 1).to_be_bytes());
    let e = open_error(too_many_writes).unwrap();
    assert!(e.to_string().contains("too many signed writes"), "{e}");
    // Restores are in strictly ascending tag order, each with its nonce, and bounded.
    let (t1, t2) = ([1u8; PARTITION_TAG_LEN], [2u8; PARTITION_TAG_LEN]);
    let n = [9u8; RESTORE_NONCE_LEN];
    let held = common::outbox_for({
        let disk = MemoryDurable::new();
        disk.put_raw(state_bytes_with_restores(&[], &[], &[(t1, n), (t2, n)]));
        disk
    })
    .unwrap();
    assert!(held.restore_pending(&PartitionTag::from_bytes(t1)));
    assert!(held.restore_pending(&PartitionTag::from_bytes(t2)));
    assert!(!held.restore_pending(&PartitionTag::from_bytes([3; PARTITION_TAG_LEN])));
    for restores in [vec![(t1, n), (t1, n)], vec![(t2, n), (t1, n)]] {
        let e = open_error(state_bytes_with_restores(&[], &[], &restores)).unwrap();
        assert!(e.to_string().contains("out of order"), "{e}");
    }
    let mut too_many_restores = state_bytes(&[], &[]);
    let at = too_many_restores.len() - 4 - 9;
    too_many_restores[at..at + 4].copy_from_slice(&(MAX_RESTORES as u32 + 1).to_be_bytes());
    let e = open_error(too_many_restores).unwrap();
    assert!(e.to_string().contains("too many restores"), "{e}");
    // As many cleared partitions as there are restores allowed, and one more.
    let cleared_n = |n: usize| {
        let tags: Vec<[u8; PARTITION_TAG_LEN]> = (0..n as u32)
            .map(|i| {
                let mut t = [0u8; PARTITION_TAG_LEN];
                t[..4].copy_from_slice(&(i + 1).to_be_bytes());
                t
            })
            .collect();
        let mut bytes = state_bytes(&[], &[]);
        bytes.truncate(bytes.len() - 9);
        bytes.push(1);
        bytes.extend_from_slice(&(n as u32).to_be_bytes());
        for t in &tags {
            bytes.extend_from_slice(t);
        }
        bytes.extend_from_slice(&0u32.to_be_bytes());
        bytes
    };
    assert!(open_error(cleared_n(MAX_RESTORES)).is_none());
    let e = open_error(cleared_n(MAX_RESTORES + 1)).unwrap();
    assert!(e.to_string().contains("too many restored"), "{e}");
    // The partitions signed in: in ascending order, no more than there are restores allowed.
    let with_signed_in = |n: usize, duplicate: bool| {
        let mut tags: Vec<[u8; PARTITION_TAG_LEN]> = (0..n as u32)
            .map(|i| {
                let mut t = [0u8; PARTITION_TAG_LEN];
                t[..4].copy_from_slice(&(i + 1).to_be_bytes());
                t
            })
            .collect();
        if duplicate {
            tags.push(tags[tags.len() - 1]);
        }
        let mut bytes = state_bytes(&[], &[]);
        bytes.truncate(bytes.len() - 4);
        bytes.extend_from_slice(&(tags.len() as u32).to_be_bytes());
        for t in &tags {
            bytes.extend_from_slice(t);
        }
        bytes
    };
    assert!(open_error(with_signed_in(MAX_RESTORES, false)).is_none());
    let e = open_error(with_signed_in(MAX_RESTORES + 1, false)).unwrap();
    assert!(
        e.to_string().contains("too many partitions signed in"),
        "{e}"
    );
    let e = open_error(with_signed_in(2, true)).unwrap();
    assert!(e.to_string().contains("out of order"), "{e}");
    // The restore requirement: a flag that is 0 or 1, and cleared partitions only while it is set, in ascending order.
    let with_tail = |flag: u8, cleared: &[[u8; PARTITION_TAG_LEN]]| {
        let mut bytes = state_bytes(&[], &[]);
        bytes.truncate(bytes.len() - 9);
        bytes.push(flag);
        bytes.extend_from_slice(&(cleared.len() as u32).to_be_bytes());
        for t in cleared {
            bytes.extend_from_slice(t);
        }
        bytes.extend_from_slice(&0u32.to_be_bytes());
        bytes
    };
    assert!(open_error(with_tail(1, &[t1, t2])).is_none());
    assert!(open_error(with_tail(0, &[])).is_none());
    let e = open_error(with_tail(2, &[])).unwrap();
    assert!(e.to_string().contains("neither 0 nor 1"), "{e}");
    let e = open_error(with_tail(0, &[t1])).unwrap();
    assert!(e.to_string().contains("without a restore"), "{e}");
    for cleared in [vec![t1, t1], vec![t2, t1]] {
        let e = open_error(with_tail(1, &cleared)).unwrap();
        assert!(e.to_string().contains("out of order"), "{e}");
    }
    // A repeated write is refused. The write is one the outbox signed.
    let block = d.block(1);
    let w = common::outbox_for(MemoryDurable::new())
        .unwrap()
        .sign_write(&d.unit, &mut d.store(), &d.w, KEY, &block)
        .unwrap();
    let counters = [(d.wp(), KEY, 1u64)];
    let entry = (w.record.to_bytes(), w.block.clone());
    assert!(open_error(state_bytes(&counters, std::slice::from_ref(&entry))).is_none());
    let e = open_error(state_bytes(&counters, &[entry.clone(), entry])).unwrap();
    assert!(e.to_string().contains("twice"), "{e}");
}

/// Needs `test-support`: it signs a record for a block that is not a block, which the outbox never does.
#[cfg(feature = "test-support")]
#[test]
fn a_block_whose_hash_is_the_records_but_that_is_not_a_block_is_refused_when_a_state_is_read() {
    let d = device();
    let junk = b"not a block at all".to_vec();
    let record = CasUpdate::sign_as_writer(
        &d.w,
        d.st.tag(),
        KEY,
        1,
        1,
        1,
        &[],
        *blake3::hash(&junk).as_bytes(),
    )
    .unwrap();
    let counters = [(d.wp(), KEY, 1u64)];
    let e = open_error(state_bytes(&counters, &[(record.to_bytes(), junk)])).unwrap();
    assert!(matches!(e, D1Error::MalformedBlock(_)), "{e:?}");
}

#[test]
fn a_publish_that_cannot_be_made_durable_forgets_nothing() {
    let d = device();
    let disk = MemoryDurable::new();
    let mut outbox = common::outbox_for(disk.clone()).unwrap();
    let mut store = d.store();
    let w = outbox
        .sign_write(&d.unit, &mut store, &d.w, KEY, &d.block(1))
        .unwrap();
    disk.fail_in(0, false);
    assert!(matches!(
        outbox.mark_published(&[w.record_hash()]).unwrap_err(),
        D1Error::Durable(_)
    ));
    assert_eq!(outbox.unpublished(), std::slice::from_ref(&w));
    assert_eq!(
        common::outbox_for(disk.clone()).unwrap().unpublished(),
        &[w]
    );
}

// ---- drafts: signed once, at upload, for a fresh floor ---------------------------------------------------------------

use common::{deliver, NOW};

fn stale(f: &Freshness) -> Freshness {
    Freshness {
        now: NOW + 8 * 86_400,
        ..f.clone()
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn drafts_wait_while_the_floor_is_stale_and_are_signed_once_at_upload() {
    let d = device();
    let mut store = d.steward.secret_store_with(&d.st, &[&d.w]);
    let disk = MemoryDurable::new();
    let mut outbox = common::outbox_for(disk.clone()).unwrap();
    let fr = fresh(&d.st, 1);
    let (a, b) = (SecretId::generate().unwrap(), SecretId::generate().unwrap());
    outbox
        .add_draft(a, "draft-name-a", b"draft-value-a")
        .unwrap();
    outbox
        .add_draft(b, "draft-name-b", b"draft-value-b")
        .unwrap();
    assert_eq!(outbox.drafts_len(), 2);

    // A stale floor: nothing is signed, nothing is made durable, the drafts stay.
    for f in [stale(&fr), fresh(&d.st, 2)] {
        assert_eq!(
            store
                .upload_drafts(&d.ring, &d.w, &mut outbox, &d.unit, &f)
                .unwrap_err(),
            D1Error::StaleFloor
        );
    }
    assert_eq!(outbox.drafts_len(), 2);
    // Only the empty state, written when the outbox was made, is on the disk.
    assert_eq!(
        (outbox.counter(&d.wp(), a.as_bytes()), disk.writes()),
        (0, 1)
    );
    assert!(
        store.cas().key_ids().next().is_none(),
        "a draft is not a record"
    );

    // A fresh floor: both are sealed and signed, once, in order; each is its own key, so each is the first of its chain.
    let report = store
        .upload_drafts(&d.ring, &d.w, &mut outbox, &d.unit, &fr)
        .unwrap();
    assert!(report.stopped.is_none(), "{:?}", report.stopped);
    assert_eq!(report.signed.len(), 2);
    assert_eq!(outbox.drafts_len(), 0);
    for (w, id) in report.signed.iter().zip([a, b]) {
        assert_eq!(&w.record.key_id, id.as_bytes());
        assert_eq!((w.record.wseq, w.record.epoch), (1, 1));
    }
    assert_eq!(
        store.get(&d.ring, &a, &fr).unwrap().as_slice(),
        b"draft-value-a"
    );
    assert_eq!(
        store.get_secret(&d.ring, &b, &fr).unwrap().name,
        "draft-name-b"
    );
    assert_eq!(store.find("draft-name-a"), vec![a]);

    // A retry re-sends the same bytes: nothing is sealed or signed again, however often it is asked.
    let sent = store.publishable(&outbox, &fr).unwrap().to_vec();
    assert_eq!(sent, report.signed);
    let again = store
        .upload_drafts(&d.ring, &d.w, &mut outbox, &d.unit, &fr)
        .unwrap();
    assert!(again.signed.is_empty() && again.stopped.is_none());
    assert_eq!(store.publishable(&outbox, &fr).unwrap(), &sent[..]);
    // The empty state, and one write for each of the two drafts.
    assert_eq!(disk.writes(), 3);
    // Retrying is an upload too: a stale floor refuses it.
    assert_eq!(
        store.publishable(&outbox, &stale(&fr)).unwrap_err(),
        D1Error::StaleFloor
    );
    // Drafts are plaintext and the durable state is not: nothing in it holds a name or a value.
    let on_disk = disk.bytes().unwrap();
    for needle in [&b"draft-name"[..], b"draft-value"] {
        assert!(!contains(&on_disk, needle));
    }
}

#[test]
fn a_draft_is_sealed_at_the_newest_epoch_and_continues_the_writers_chain_after_a_rotation() {
    let mut d = device();
    let mut store = d.steward.secret_store_with(&d.st, &[&d.w]);
    let mut outbox = common::outbox_for(MemoryDurable::new()).unwrap();
    let fr1 = fresh(&d.st, 1);
    // A first write, signed and published at epoch 1.
    let (a, first) = store
        .create(&d.ring, &d.w, &mut outbox, &d.unit, "n", b"one", &fr1)
        .unwrap();
    assert_eq!((first.epoch, first.wseq), (1, 1));
    // A draft is made while the device is cut off; meanwhile the partition rotates (a device was added and then dropped).
    outbox.add_draft(a, "n", b"two").unwrap();
    let rotation = d.st.rotate(&d.steward.realm, &d.steward.key, 2).unwrap();
    assert_eq!(deliver(&mut d.ring, &rotation), 1);
    store
        .add_writer_list(&d.steward.list(&d.st, 2, &[&d.w]))
        .unwrap();
    let fr2 = fresh(&d.st, 2);
    // The first upload that can happen seals at epoch 2 and continues the chain from the writer's own latest record.
    let report = store
        .upload_drafts(&d.ring, &d.w, &mut outbox, &d.unit, &fr2)
        .unwrap();
    assert!(report.stopped.is_none(), "{:?}", report.stopped);
    let w = &report.signed[0];
    assert_eq!((w.record.epoch, w.record.wseq), (2, 2));
    assert_eq!(w.record.parents, vec![first.record_hash()]);
    assert_eq!(D1Block::from_canonical_bytes(&w.block).unwrap().epoch_id, 2);
    assert_eq!(store.get(&d.ring, &a, &fr2).unwrap().as_slice(), b"two");
    assert_eq!(store.cas().head(a.as_bytes()).unwrap().epoch, 2);
}

#[test]
fn an_upload_stops_at_the_first_draft_that_cannot_be_signed_and_signs_it_once_later() {
    let d = device();
    let mut store = d.steward.secret_store_with(&d.st, &[&d.w]);
    let disk = MemoryDurable::new();
    let mut outbox = common::outbox_for(disk.clone()).unwrap();
    let fr = fresh(&d.st, 1);
    let ids: Vec<SecretId> = (0..3).map(|_| SecretId::generate().unwrap()).collect();
    for (i, id) in ids.iter().enumerate() {
        outbox
            .add_draft(*id, "n", format!("v{i}").as_bytes())
            .unwrap();
    }
    // The second draft's write cannot be made durable.
    disk.fail_in(1, false);
    let report = store
        .upload_drafts(&d.ring, &d.w, &mut outbox, &d.unit, &fr)
        .unwrap();
    assert_eq!(report.signed.len(), 1);
    assert!(
        matches!(report.stopped, Some(D1Error::Durable(_))),
        "{:?}",
        report.stopped
    );
    assert_eq!(
        outbox.drafts_len(),
        2,
        "the draft that failed and the one after it are still drafts"
    );
    assert!(store.cas().head(ids[1].as_bytes()).is_none());
    // Tried again, it is signed, and the chain has no gap and no repeat.
    let report = store
        .upload_drafts(&d.ring, &d.w, &mut outbox, &d.unit, &fr)
        .unwrap();
    assert!(report.stopped.is_none());
    assert_eq!(report.signed.len(), 2);
    assert_eq!(outbox.unpublished().len(), 3);
    for id in &ids {
        assert_eq!(store.cas().stored(id.as_bytes()).count(), 1);
    }

    // A writer that is not listed: the draft stays, and the reason is reported.
    let mut other_outbox = common::outbox_for(MemoryDurable::new()).unwrap();
    let outsider = writer_key(&d.steward.realm_id, d.st.tag(), 9);
    other_outbox
        .add_draft(SecretId::generate().unwrap(), "x", b"y")
        .unwrap();
    let report = store
        .upload_drafts(&d.ring, &outsider, &mut other_outbox, &d.unit, &fr)
        .unwrap();
    assert_eq!(report.stopped, Some(D1Error::NotAWriter));
    assert_eq!(other_outbox.drafts_len(), 1);
    assert_eq!(other_outbox.counter(&outsider.public().to_bytes(), &KEY), 0);
}

#[test]
fn a_draft_is_checked_when_it_is_kept() {
    let mut outbox = common::outbox_for(MemoryDurable::new()).unwrap();
    let id = SecretId::generate().unwrap();
    for bad in ["", &"x".repeat(129)] {
        assert!(matches!(
            outbox.add_draft(id, bad, b"v").unwrap_err(),
            D1Error::InvalidSecretName(_)
        ));
    }
    assert!(matches!(
        outbox
            .add_draft(id, "n", &vec![0u8; MAX_DRAFT_VALUE + 1])
            .unwrap_err(),
        D1Error::TooLarge(_)
    ));
    assert!(outbox.add_draft(id, &"x".repeat(128), b"v").is_ok());
    assert!(outbox
        .add_draft(id, "n", &vec![0u8; MAX_DRAFT_VALUE])
        .is_ok());
    for _ in 2..MAX_DRAFTS {
        outbox.add_draft(id, "n", b"v").unwrap();
    }
    assert!(matches!(
        outbox.add_draft(id, "n", b"v").unwrap_err(),
        D1Error::TooLarge(_)
    ));
    assert_eq!(
        format!("{outbox:?}"),
        "Outbox { counters: 0, unpublished: 0, drafts: 1024 }"
    );
}

// ---- every signature goes through the outbox ---------------------------------------------------------------------------

#[test]
fn a_write_of_a_secret_after_the_local_store_was_lost_is_refused_until_the_records_are_taken_in_again(
) {
    let d = device();
    let fr = fresh(&d.st, 1);
    let mut outbox = common::outbox_for(MemoryDurable::new()).unwrap();
    let mut store = d.steward.secret_store_with(&d.st, &[&d.w]);
    let id = SecretId::generate().unwrap();
    let first = store
        .put(&d.ring, &d.w, &mut outbox, &d.unit, &id, "n", b"one", &fr)
        .unwrap();
    assert_eq!(first.wseq, 1);
    // The local store is lost before it syncs with anyone: the device signs nothing in it, however often it tries.
    let mut lost = d.steward.secret_store_with(&d.st, &[&d.w]);
    for _ in 0..4 {
        let err = lost
            .put(&d.ring, &d.w, &mut outbox, &d.unit, &id, "n", b"two", &fr)
            .unwrap_err();
        assert_eq!(err, D1Error::WriterBehind { held: 0, signed: 1 });
    }
    assert_eq!(outbox.unpublished().len(), 1);
    assert_eq!(outbox.counter(&d.wp(), id.as_bytes()), 1);
    // A merge is refused the same way, and so is the upload of a draft.
    let err = lost
        .resolve_conflict(
            &d.ring,
            &d.w,
            &mut outbox,
            &d.unit,
            &id,
            &[[1; 32]],
            "n",
            b"x",
            &fr,
        )
        .unwrap_err();
    assert!(
        matches!(
            err,
            D1Error::WriterBehind { .. } | D1Error::ConflictNotFound
        ),
        "{err:?}"
    );
    outbox.add_draft(id, "n", b"draft").unwrap();
    let report = lost
        .upload_drafts(&d.ring, &d.w, &mut outbox, &d.unit, &fr)
        .unwrap();
    assert!(matches!(report.stopped, Some(D1Error::WriterBehind { .. })));
    // The records come back from a peer, and the next write is the next wseq.
    lost.sync_from(&store);
    let second = lost
        .put(&d.ring, &d.w, &mut outbox, &d.unit, &id, "n", b"three", &fr)
        .unwrap();
    assert_eq!(second.wseq, 2);
}

#[test]
fn a_merge_is_signed_through_the_outbox_with_the_same_counter_and_the_same_refusals() {
    let d = device();
    let w2 = writer_key(&d.steward.realm_id, d.st.tag(), 2);
    let fr = fresh(&d.st, 1);
    let list = d.steward.list(&d.st, 1, &[&d.w, &w2]);
    let (mut a, mut b) = (
        SecretStore::new(&d.st, d.steward.certs()),
        SecretStore::new(&d.st, d.steward.certs()),
    );
    a.add_writer_list(&list).unwrap();
    b.add_writer_list(&list).unwrap();
    let (mut oa, mut ob) = (
        common::outbox_for(MemoryDurable::new()).unwrap(),
        common::outbox_for(MemoryDurable::new()).unwrap(),
    );
    let id = SecretId::generate().unwrap();
    a.put(&d.ring, &d.w, &mut oa, &d.unit, &id, "n", b"v1", &fr)
        .unwrap();
    b.sync_from(&a);
    a.put(&d.ring, &d.w, &mut oa, &d.unit, &id, "n", b"from-a", &fr)
        .unwrap();
    b.put(&d.ring, &w2, &mut ob, &d.unit, &id, "n", b"from-b", &fr)
        .unwrap();
    a.sync_from(&b);
    let conflicts = a.cas().conflicts(id.as_bytes());
    assert_eq!(conflicts.len(), 1);
    // Nothing that is not a conflict can be settled, and a refused merge signs nothing and moves no counter.
    let before = (oa.unpublished().len(), oa.counter(&d.wp(), id.as_bytes()));
    let err = a
        .resolve_conflict(
            &d.ring,
            &d.w,
            &mut oa,
            &d.unit,
            &id,
            &[[7; 32]],
            "n",
            b"m",
            &fr,
        )
        .unwrap_err();
    assert_eq!(err, D1Error::ConflictNotFound);
    let err = a
        .resolve_conflict(&d.ring, &d.w, &mut oa, &d.unit, &id, &[], "n", b"m", &fr)
        .unwrap_err();
    assert_eq!(err, D1Error::ConflictNotFound);
    assert_eq!(
        before,
        (oa.unpublished().len(), oa.counter(&d.wp(), id.as_bytes()))
    );
    // The merge is the next wseq of the writer, is durable in the outbox before it is returned, and settles the conflict.
    let merge = a
        .resolve_conflict(
            &d.ring, &d.w, &mut oa, &d.unit, &id, &conflicts, "n", b"merged", &fr,
        )
        .unwrap();
    assert_eq!(merge.wseq, 3);
    assert_eq!(oa.counter(&d.wp(), id.as_bytes()), 3);
    assert_eq!(oa.unpublished().last().unwrap().record, merge);
    assert!(a.cas().conflicts(id.as_bytes()).is_empty());
    // A merge whose store lacks the writer's own records is refused like any write.
    let mut lost = SecretStore::new(&d.st, d.steward.certs());
    lost.add_writer_list(&list).unwrap();
    let err = lost
        .resolve_conflict(
            &d.ring, &d.w, &mut oa, &d.unit, &id, &conflicts, "n", b"merged", &fr,
        )
        .unwrap_err();
    assert!(
        matches!(
            err,
            D1Error::WriterBehind { .. } | D1Error::ConflictNotFound
        ),
        "{err:?}"
    );
}

#[test]
fn a_secret_prints_neither_its_name_nor_its_value() {
    let d = device();
    let fr = fresh(&d.st, 1);
    let mut outbox = common::outbox_for(MemoryDurable::new()).unwrap();
    let mut store = d.steward.secret_store_with(&d.st, &[&d.w]);
    let (id, _) = store
        .create(
            &d.ring,
            &d.w,
            &mut outbox,
            &d.unit,
            "wifi-password-home",
            b"hunter2",
            &fr,
        )
        .unwrap();
    let secret = store.get_secret(&d.ring, &id, &fr).unwrap();
    assert_eq!(secret.name, "wifi-password-home");
    let shown = format!("{secret:?} {secret:#?}");
    assert!(
        !shown.contains("wifi") && !shown.contains("hunter2"),
        "{shown}"
    );
}

#[test]
fn the_unpublished_bytes_and_the_draft_bytes_are_bounded_and_the_refusal_says_what_the_bound_is() {
    let d = device();
    let mut store = d.store();
    let one = d.block(1);
    let size = one.to_canonical_bytes().len();
    // A bound of two writes' worth of bytes: the third is refused with the bound in the message.
    let mut outbox = common::outbox_with_limits(usize::MAX, usize::MAX, 2 * (size + 400));
    outbox
        .sign_write(&d.unit, &mut store, &d.w, KEY, &one)
        .unwrap();
    outbox
        .sign_write(&d.unit, &mut store, &d.w, KEY, &one)
        .unwrap();
    let err = outbox
        .sign_write(&d.unit, &mut store, &d.w, KEY, &one)
        .unwrap_err();
    let D1Error::TooLarge(why) = &err else {
        panic!("{err:?}")
    };
    assert!(
        why.contains("publish first") && why.contains(&(2 * (size + 400)).to_string()),
        "{why}"
    );
    assert_eq!(outbox.counter(&d.wp(), &KEY), 2);
    let hashes: Vec<_> = outbox
        .unpublished()
        .iter()
        .map(|u| u.record_hash())
        .collect();
    outbox.mark_published(&hashes).unwrap();
    outbox
        .sign_write(&d.unit, &mut store, &d.w, KEY, &one)
        .unwrap();
    // The cap on the bytes of drafts.
    let id = SecretId::generate().unwrap();
    let big = vec![0u8; MAX_DRAFT_VALUE];
    for _ in 0..MAX_DRAFT_BYTES / MAX_DRAFT_VALUE {
        outbox.add_draft(id, "n", &big).unwrap();
    }
    let err = outbox.add_draft(id, "n", b"v").unwrap_err();
    let D1Error::TooLarge(why) = &err else {
        panic!("{err:?}")
    };
    assert!(why.contains(&MAX_DRAFT_BYTES.to_string()), "{why}");
    assert_eq!(MAX_UNPUBLISHED_BYTES, 64 * 1024 * 1024);
    assert_eq!(MAX_DRAFT_BYTES, 64 * 1024 * 1024);
}

#[test]
fn the_drafts_are_listed_for_the_caller_to_persist_and_each_is_signed_once() {
    let d = device();
    let fr = fresh(&d.st, 1);
    let mut store = d.steward.secret_store_with(&d.st, &[&d.w]);
    let mut outbox = common::outbox_for(MemoryDurable::new()).unwrap();
    let (a, b) = (SecretId::generate().unwrap(), SecretId::generate().unwrap());
    outbox.add_draft(a, "first", b"1").unwrap();
    outbox.add_draft(b, "second", b"2").unwrap();
    let listed: Vec<_> = outbox
        .drafts()
        .iter()
        .map(|dr| (dr.id, dr.name.clone(), dr.value.to_vec()))
        .collect();
    assert_eq!(
        listed,
        vec![
            (a, "first".to_string(), b"1".to_vec()),
            (b, "second".to_string(), b"2".to_vec())
        ]
    );
    let report = store
        .upload_drafts(&d.ring, &d.w, &mut outbox, &d.unit, &fr)
        .unwrap();
    assert_eq!(report.signed.len(), 2);
    assert!(outbox.drafts().is_empty());
    // A caller that crashed before it dropped its copy adds the draft again: it is signed again as the next wseq of its
    // secret (a duplicate write, not a second record for one wseq).
    outbox.add_draft(a, "first", b"1").unwrap();
    let report = store
        .upload_drafts(&d.ring, &d.w, &mut outbox, &d.unit, &fr)
        .unwrap();
    assert_eq!(report.signed.len(), 1);
    assert_eq!(report.signed[0].record.wseq, 2);
    let mut seen = std::collections::BTreeSet::new();
    for w in outbox.unpublished() {
        assert!(
            seen.insert((w.record.key_id, w.record.wseq)),
            "one record for each wseq"
        );
    }
}

#[test]
fn the_byte_bound_of_the_unpublished_writes_is_inclusive_and_is_checked_when_a_state_is_read() {
    let d = device();
    let one = d.block(1);
    let mut probe = d.store();
    let sizes: Vec<usize> = {
        let mut o = common::outbox_for(MemoryDurable::new()).unwrap();
        (0..2)
            .map(|_| {
                let w = o.sign_write(&d.unit, &mut probe, &d.w, KEY, &one).unwrap();
                w.record.to_bytes().len() + w.block.len()
            })
            .collect()
    };
    let both = sizes[0] + sizes[1];
    let open = |cap: usize| common::outbox_with_limits(usize::MAX, usize::MAX, cap);
    // Two writes fit a bound of exactly their bytes, and not one byte less.
    let mut store = d.store();
    let mut exact = open(both);
    exact
        .sign_write(&d.unit, &mut store, &d.w, KEY, &one)
        .unwrap();
    exact
        .sign_write(&d.unit, &mut store, &d.w, KEY, &one)
        .unwrap();
    assert!(exact
        .sign_write(&d.unit, &mut store, &d.w, KEY, &one)
        .is_err());
    let mut store = d.store();
    let mut short = open(both - 1);
    short
        .sign_write(&d.unit, &mut store, &d.w, KEY, &one)
        .unwrap();
    assert!(matches!(
        short.sign_write(&d.unit, &mut store, &d.w, KEY, &one),
        Err(D1Error::TooLarge(_))
    ));
    // A state that holds more bytes than the bound is refused when it is read, whatever else it holds: two outboxes each
    // below the bound, joined, are above it.
    let key_b = [0x4c; KEY_ID_LEN];
    let big = d
        .ring
        .seal_for_tag(d.st.tag(), 1, &vec![7u8; 4_000_000])
        .unwrap();
    let mut entries = vec![];
    let mut counters = vec![];
    for key in [KEY, key_b] {
        let mut store = d.store();
        let mut o = common::outbox_for(MemoryDurable::new()).unwrap();
        for _ in 0..9 {
            let w = o.sign_write(&d.unit, &mut store, &d.w, key, &big).unwrap();
            entries.push((w.record.to_bytes(), w.block));
        }
        counters.push((d.wp(), key, 9u64));
    }
    counters.sort();
    let joined = state_bytes(&counters, &entries);
    assert!(joined.len() > MAX_UNPUBLISHED_BYTES);
    let e = open_error(joined).unwrap();
    assert!(e.to_string().contains("too many bytes"), "{e}");
    let half = state_bytes(&counters, &entries[..9]);
    assert!(open_error(half).is_none());
}

#[test]
fn only_a_merge_of_current_conflicts_is_signed_and_a_partial_list_is_refused() {
    let d = device();
    let w2 = writer_key(&d.steward.realm_id, d.st.tag(), 2);
    let fr = fresh(&d.st, 1);
    let list = d.steward.list(&d.st, 1, &[&d.w, &w2]);
    let make = || {
        let mut s = SecretStore::new(&d.st, d.steward.certs());
        s.add_writer_list(&list).unwrap();
        s
    };
    let (mut a, mut b) = (make(), make());
    let new = || common::outbox_for(MemoryDurable::new()).unwrap();
    let (mut oa, mut ob) = (new(), new());
    let id = SecretId::generate().unwrap();
    a.put(&d.ring, &d.w, &mut oa, &d.unit, &id, "n", b"v1", &fr)
        .unwrap();
    b.sync_from(&a);
    a.put(&d.ring, &d.w, &mut oa, &d.unit, &id, "n", b"a", &fr)
        .unwrap();
    b.put(&d.ring, &w2, &mut ob, &d.unit, &id, "n", b"b", &fr)
        .unwrap();
    a.sync_from(&b);
    let real = a.cas().conflicts(id.as_bytes())[0];
    // One real conflict and one that is not: refused whole, nothing signed.
    let err = a
        .resolve_conflict(
            &d.ring,
            &d.w,
            &mut oa,
            &d.unit,
            &id,
            &[real, [9; 32]],
            "n",
            b"m",
            &fr,
        )
        .unwrap_err();
    assert_eq!(err, D1Error::ConflictNotFound);
    assert_eq!(a.cas().conflicts(id.as_bytes()), vec![real]);
    assert!(a
        .resolve_conflict(
            &d.ring,
            &d.w,
            &mut oa,
            &d.unit,
            &id,
            &[real],
            "n",
            b"m",
            &fr
        )
        .is_ok());
}

// ---- a lost outbox, and the unit it belongs to ------------------------------------------------------------------------

#[test]
fn a_unit_that_keeps_its_secrets_and_loses_its_outbox_signs_nothing_it_has_signed_before() {
    let d = device();
    let fr = fresh(&d.st, 1);
    let tag = *d.st.tag();
    let mut unit = common::test_unit();
    // First life: the outbox is made with the unit, then the unit is granted generation 0 and writes.
    let disk = MemoryDurable::new();
    let mut outbox = Outbox::create(disk.clone(), &unit).unwrap();
    unit.record_gen_persisted(tag, 0, |_| Ok(())).unwrap();
    let mut store = d.steward.secret_store_with(&d.st, &[&d.w]);
    let id = SecretId::generate().unwrap();
    let first = store
        .put(&d.ring, &d.w, &mut outbox, &d.unit, &id, "n", b"one", &fr)
        .unwrap();
    assert_eq!(first.wseq, 1);
    // The app is reinstalled five times: its files go, the keychain (the secrets and the install marker) stays. The outbox
    // is not opened empty, it is not made as if the unit were new, and what is recovered signs nothing until it is restored.
    for _ in 0..5 {
        let gone = MemoryDurable::new();
        let marker = unit.install_marker();
        let e = Outbox::open(gone.clone(), &unit, Some(&marker)).err();
        assert_eq!(e, Some(D1Error::OutboxMissing));
        let e = Outbox::create(gone.clone(), &unit).err();
        assert_eq!(e, Some(D1Error::OutboxMissing));
        assert!(gone.bytes().is_none(), "nothing was made");
        let mut recovered = Outbox::recover(gone.clone(), &unit).unwrap();
        assert!(recovered.restore_required() && recovered.restore_pending(&tag));
        // A store that lost its records, a writer that is listed, a fresh floor: only the restore is missing.
        let mut lost = d.steward.secret_store_with(&d.st, &[&d.w]);
        let e = lost
            .put(
                &d.ring,
                &d.w,
                &mut recovered,
                &d.unit,
                &id,
                "n",
                b"again",
                &fr,
            )
            .unwrap_err();
        assert_eq!(e, D1Error::RestorePending);
        assert!(recovered.unpublished().is_empty());
        // Opened again later it is the recovered outbox, still requiring the restore.
        let again = Outbox::open(gone, &unit, Some(&marker)).unwrap();
        assert!(again.restore_required());
    }
    assert_eq!(first.wseq, 1);
}

#[test]
fn an_outbox_is_made_once_for_a_new_unit_and_is_never_made_by_opening_nothing() {
    let unit = common::test_unit();
    let marker = unit.install_marker();
    // Opening nothing is an error, for a new unit as for any other.
    let disk = MemoryDurable::new();
    assert_eq!(
        Outbox::open(disk.clone(), &unit, Some(&marker)).err(),
        Some(D1Error::OutboxMissing)
    );
    assert!(disk.bytes().is_none());
    // Making one stores it; making another over it, or recovering over it, is refused and changes nothing.
    let made = Outbox::create(disk.clone(), &unit).unwrap();
    assert!(!made.restore_required());
    let bytes = disk.bytes();
    assert!(bytes.is_some());
    assert_eq!(
        Outbox::create(disk.clone(), &unit).err(),
        Some(D1Error::OutboxExists)
    );
    assert_eq!(
        Outbox::recover(disk.clone(), &unit).err(),
        Some(D1Error::OutboxExists)
    );
    assert_eq!(disk.bytes(), bytes);
    assert!(Outbox::open(disk.clone(), &unit, Some(&marker)).is_ok());
    // A unit whose secrets record a writer generation is not new.
    let mut granted = common::test_unit();
    granted
        .record_gen_persisted(PartitionTag::from_bytes([1; 16]), 0, |_| Ok(()))
        .unwrap();
    assert_eq!(
        Outbox::create(MemoryDurable::new(), &granted).err(),
        Some(D1Error::OutboxMissing)
    );
    // An empty state that cannot be stored is no outbox.
    let failing = MemoryDurable::new();
    failing.fail_in(0, false);
    assert!(matches!(
        Outbox::create(failing.clone(), &unit),
        Err(D1Error::Durable(_))
    ));
    assert!(failing.bytes().is_none());
    failing.fail_in(0, false);
    assert!(matches!(
        Outbox::recover(failing.clone(), &unit),
        Err(D1Error::Durable(_))
    ));
    assert!(failing.bytes().is_none());
}

#[test]
fn an_outbox_belongs_to_its_unit_and_the_restore_status_is_worked_out_from_the_marker() {
    let unit = common::test_unit();
    let other = DeviceSecrets::generate().unwrap();
    let disk = MemoryDurable::new();
    Outbox::create(disk.clone(), &unit).unwrap();
    // Another unit's secrets do not open it.
    let e = Outbox::open(disk.clone(), &other, Some(&other.install_marker())).err();
    assert!(matches!(e, Some(D1Error::InvalidOutbox(_))), "{e:?}");
    // The marker the caller found decides: the unit's own marker is an installed unit; none, or another unit's, is a
    // restored one, and the requirement is stored.
    let own = unit.install_marker();
    assert!(!Outbox::open(disk.clone(), &unit, Some(&own))
        .unwrap()
        .restore_required());
    assert_eq!(
        unit.restore_status(Some(&other.install_marker())),
        RestoreStatus::Restored
    );
    let foreign = Outbox::open(disk.clone(), &unit, Some(&other.install_marker())).unwrap();
    assert!(foreign.restore_required());
    // It is stored: the next open, with the right marker, still requires it.
    assert!(Outbox::open(disk.clone(), &unit, Some(&own))
        .unwrap()
        .restore_required());
    let disk = MemoryDurable::new();
    Outbox::create(disk.clone(), &unit).unwrap();
    assert!(Outbox::open(disk.clone(), &unit, None)
        .unwrap()
        .restore_required());
}

#[test]
fn a_restore_is_never_finished_with_an_empty_list() {
    let unit = common::test_unit();
    let disk = MemoryDurable::new();
    Outbox::create(disk.clone(), &unit).unwrap();
    // Nothing was signed and the unit holds no generation, so nothing needs restoring; an empty list still names nothing.
    let mut outbox = Outbox::open(disk, &unit, None).unwrap();
    assert!(outbox.restore_required());
    assert_eq!(
        outbox.finish_restore(&unit, &[]),
        Err(D1Error::RestorePending)
    );
    assert!(outbox.restore_required());
}

#[test]
fn a_restore_is_finished_only_when_every_partition_the_unit_signed_in_or_holds_a_generation_for_is_restored(
) {
    let d = device();
    let tag = *d.st.tag();
    let other = *d.steward.private("other").tag();
    let mut unit = common::test_unit();
    let disk = MemoryDurable::new();
    let mut outbox = Outbox::create(disk.clone(), &unit).unwrap();
    // The unit signs in one partition.
    let mut store = d.store();
    outbox
        .sign_write(&d.unit, &mut store, &d.w, KEY, &d.block(1))
        .unwrap();
    // It is restored (its marker is not found): the requirement is recorded.
    let mut outbox = Outbox::open(disk.clone(), &unit, None).unwrap();
    assert!(outbox.restore_required());
    // An empty list is refused, and so is a list without the partition it signed in.
    assert_eq!(
        outbox.finish_restore(&unit, &[]),
        Err(D1Error::RestorePending)
    );
    assert_eq!(
        outbox.finish_restore(&unit, &[other]),
        Err(D1Error::RestorePending)
    );
    // A list with the partition, which has no accepted restore, is refused.
    assert_eq!(
        outbox.finish_restore(&unit, &[tag]),
        Err(D1Error::RestorePending)
    );
    assert!(outbox.restore_required());
    // The secrets hold a writer generation for another partition: it is needed too.
    unit.record_gen_persisted(other, 0, |_| Ok(())).unwrap();
    assert_eq!(
        outbox.finish_restore(&unit, &[tag, other]),
        Err(D1Error::RestorePending)
    );
    assert!(Outbox::open(disk, &unit, None).unwrap().restore_required());
}

// ---- no signature without a recorded generation ----------------------------------------------------------------------

#[test]
fn a_consumer_that_never_records_a_generation_can_sign_nothing_however_often_it_reinstalls() {
    let d = device();
    let fr = fresh(&d.st, 1);
    // The secrets never get `record_gen`: the consumer does not make that call when it accepts a grant.
    let unit = common::test_unit();
    assert!(unit.max_gen(d.st.tag()).is_none());
    let id = SecretId::generate().unwrap();
    for _ in 0..5 {
        // Each reinstall finds no outbox and makes one (the unit looks new), and the first write is refused.
        let mut outbox = Outbox::create(MemoryDurable::new(), &unit).unwrap();
        let mut store = d.steward.secret_store_with(&d.st, &[&d.w]);
        let e = store
            .put(&d.ring, &d.w, &mut outbox, &unit, &id, "n", b"one", &fr)
            .unwrap_err();
        assert_eq!(e, D1Error::NoWriterGeneration);
        let e = store
            .create(&d.ring, &d.w, &mut outbox, &unit, "n", b"one", &fr)
            .unwrap_err();
        assert_eq!(e, D1Error::NoWriterGeneration);
        assert!(outbox.unpublished().is_empty());
        assert_eq!(outbox.counter(&d.wp(), id.as_bytes()), 0);
        // A draft is refused at upload, and stays.
        outbox.add_draft(id, "n", b"draft").unwrap();
        let report = store
            .upload_drafts(&d.ring, &d.w, &mut outbox, &unit, &fr)
            .unwrap();
        assert_eq!(report.stopped, Some(D1Error::NoWriterGeneration));
        assert_eq!(outbox.drafts_len(), 1);
        // And so is a merge and a bare signature.
        assert_eq!(
            outbox
                .sign_write(&unit, &mut d.store(), &d.w, KEY, &d.block(1))
                .unwrap_err(),
            D1Error::NoWriterGeneration
        );
        assert_eq!(
            outbox
                .sign_merge(&unit, &mut d.store(), &d.w, KEY, &[[1; 32]], &d.block(1))
                .unwrap_err(),
            D1Error::ConflictNotFound,
            "a merge needs conflicts before it needs anything else"
        );
    }
}

#[test]
fn the_outbox_signs_where_the_secrets_record_a_generation_and_nowhere_else_and_for_its_own_unit() {
    let d = device();
    let other_tag = *d.steward.private("other").tag();
    let mut outbox = common::new_outbox();
    let mut store = d.store();
    // The recorded generation is for the partition of the store: another partition's generation does not count.
    let mut elsewhere = common::test_unit();
    elsewhere
        .record_gen_persisted(other_tag, 0, |_| Ok(()))
        .unwrap();
    assert_eq!(
        outbox
            .sign_write(&elsewhere, &mut store, &d.w, KEY, &d.block(1))
            .unwrap_err(),
        D1Error::NoWriterGeneration
    );
    assert!(outbox
        .sign_write(&d.unit, &mut store, &d.w, KEY, &d.block(1))
        .is_ok());
    // Another unit's secrets are not this outbox's.
    let mut stranger = DeviceSecrets::generate().unwrap();
    stranger
        .record_gen_persisted(*d.st.tag(), 0, |_| Ok(()))
        .unwrap();
    let e = outbox
        .sign_write(&stranger, &mut store, &d.w, KEY, &d.block(2))
        .unwrap_err();
    assert!(matches!(e, D1Error::InvalidOutbox(_)), "{e:?}");
    assert_eq!(outbox.counter(&d.wp(), &KEY), 1);
}

// ---- a generation that is recorded is stored ---------------------------------------------------------------------------

#[test]
fn a_generation_is_recorded_only_with_the_secrets_stored_and_a_reinstall_then_finds_it() {
    let d = device();
    let fr = fresh(&d.st, 1);
    let tag = *d.st.tag();
    // The keychain: the bytes of the secrets, written by the function the consumer gives.
    let mut keychain = common::test_unit().to_bytes().to_vec();
    let mut unit = DeviceSecrets::from_bytes(&keychain).unwrap();
    let mut outbox = Outbox::create(MemoryDurable::new(), &unit).unwrap();
    // A store that cannot be written records nothing: the secrets are unchanged, and nothing signs.
    let e = unit
        .record_gen_persisted(tag, 0, |_| Err(D1Error::Durable("keychain locked".into())))
        .unwrap_err();
    assert!(matches!(e, D1Error::Durable(_)), "{e:?}");
    assert_eq!(unit.max_gen(&tag), None);
    let mut store = d.steward.secret_store_with(&d.st, &[&d.w]);
    let id = SecretId::generate().unwrap();
    assert_eq!(
        store
            .put(&d.ring, &d.w, &mut outbox, &unit, &id, "n", b"one", &fr)
            .unwrap_err(),
        D1Error::NoWriterGeneration
    );
    // Recorded and written back: the keychain holds it, and signing works.
    assert!(unit
        .record_gen_persisted(tag, 0, |s| {
            keychain = s.to_bytes().to_vec();
            Ok(())
        })
        .unwrap());
    assert_eq!(
        DeviceSecrets::from_bytes(&keychain).unwrap().max_gen(&tag),
        Some(0)
    );
    let first = store
        .put(&d.ring, &d.w, &mut outbox, &unit, &id, "n", b"one", &fr)
        .unwrap();
    assert_eq!(first.wseq, 1);
    // An unchanged record is not stored again.
    assert!(!unit
        .record_gen_persisted(tag, 0, |_| panic!("stored again"))
        .unwrap());
    // Five reinstalls: the secrets come back from the keychain with the generation in them, so the unit is not taken for
    // new, and what is recovered signs nothing until it is restored.
    for _ in 0..5 {
        let unit = DeviceSecrets::from_bytes(&keychain).unwrap();
        let gone = MemoryDurable::new();
        assert_eq!(
            Outbox::create(gone.clone(), &unit).err(),
            Some(D1Error::OutboxMissing)
        );
        let mut recovered = Outbox::recover(gone, &unit).unwrap();
        let mut lost = d.steward.secret_store_with(&d.st, &[&d.w]);
        assert_eq!(
            lost.put(
                &d.ring,
                &d.w,
                &mut recovered,
                &unit,
                &id,
                "n",
                b"again",
                &fr
            )
            .unwrap_err(),
            D1Error::RestorePending
        );
    }
}
