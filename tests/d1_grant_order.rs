//! The order a batch of grants is published in carries no information about who they are for.

mod common;

use common::{Steward, LEDGER};
use storage_kit::d1::*;

const DEVICES: usize = 16;

fn id(i: usize) -> String {
    format!("device-{i:02}")
}

/// A partition with `DEVICES` enrolled devices (ids in ascending order) and one keyring each.
fn roster(steward: &Steward) -> (PartitionState, Vec<DeviceKeyring>) {
    let mut st = steward.private("person-a");
    let rings = (0..DEVICES)
        .map(|i| {
            let ring = steward.keyring(DeviceSealKey::generate().unwrap());
            steward.enrol(&mut st, &id(i), ring.public()).unwrap();
            ring
        })
        .collect();
    (st, rings)
}

/// For each device in id order, the position in `grants` of the one grant addressed to it.
fn positions(rings: &mut [DeviceKeyring], grants: &[EpochGrant]) -> Vec<usize> {
    rings
        .iter_mut()
        .map(|ring| {
            let mine: Vec<usize> = grants
                .iter()
                .enumerate()
                .filter(|(_, g)| ring.accept(g).unwrap() == GrantOutcome::Accepted)
                .map(|(i, _)| i)
                .collect();
            assert_eq!(mine.len(), 1, "exactly one grant is addressed to a device");
            mine[0]
        })
        .collect()
}

fn ascending(v: &[usize]) -> bool {
    v.windows(2).all(|w| w[0] < w[1])
}

#[test]
fn a_rotation_publishes_its_grants_sorted_by_their_own_hash() {
    let steward = Steward::new();
    let (mut st, _rings) = roster(&steward);
    let rot = st.rotate(&steward.realm, &steward.key, LEDGER).unwrap();
    assert_eq!(rot.grants.len(), DEVICES);
    let keys: Vec<[u8; 32]> = rot.grants.iter().map(|g| g.publication_key()).collect();
    assert!(keys.windows(2).all(|w| w[0] < w[1]), "strictly ascending");
    // The key is the BLAKE3 hash of the canonical bytes, and nothing else.
    for g in &rot.grants {
        assert_eq!(
            g.publication_key(),
            *blake3::hash(&g.to_canonical_bytes()).as_bytes()
        );
    }
}

#[test]
fn a_grants_position_does_not_follow_the_roster_order() {
    let steward = Steward::new();
    let (mut st, mut rings) = roster(&steward);
    for _ in 0..3 {
        let rot = st.rotate(&steward.realm, &steward.key, LEDGER).unwrap();
        let p = positions(&mut rings, &rot.grants);
        // Each device's grant sits somewhere; reading the roster in order does not read the batch in order, in reverse
        // order, or in any fixed pattern across rotations (16! orders; a fixed order would show up here).
        assert!(!ascending(&p), "{p:?}");
        let mut reversed = p.clone();
        reversed.reverse();
        assert!(!ascending(&reversed), "{p:?}");
        let mut sorted = p.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, (0..DEVICES).collect::<Vec<_>>());
    }
}

#[test]
fn a_revocation_batch_is_ordered_the_same_way_and_leaves_out_the_revoked_device() {
    let steward = Steward::new();
    let (mut st, mut rings) = roster(&steward);
    let rot = st
        .revoke_device(&steward.realm, &steward.key, LEDGER, &id(3))
        .unwrap();
    assert_eq!(rot.grants.len(), DEVICES - 1);
    let keys: Vec<[u8; 32]> = rot.grants.iter().map(|g| g.publication_key()).collect();
    assert!(keys.windows(2).all(|w| w[0] < w[1]));
    let revoked = rings.remove(3);
    drop(revoked);
    let p = positions(&mut rings, &rot.grants);
    assert!(!ascending(&p), "{p:?}");
}

#[test]
fn the_order_does_not_depend_on_the_order_devices_enrolled_in() {
    // The same set of devices enrolled in two different orders: both batches are in hash order, and in neither is the
    // enrolment order visible.
    let steward = Steward::new();
    for reverse in [false, true] {
        let mut st = steward.private("person-a");
        let mut rings: Vec<(usize, DeviceKeyring)> = Vec::new();
        let mut order: Vec<usize> = (0..DEVICES).collect();
        if reverse {
            order.reverse();
        }
        for i in order {
            let ring = steward.keyring(DeviceSealKey::generate().unwrap());
            steward.enrol(&mut st, &id(i), ring.public()).unwrap();
            rings.push((i, ring));
        }
        let rot = st.rotate(&steward.realm, &steward.key, LEDGER).unwrap();
        assert!(rot
            .grants
            .windows(2)
            .all(|w| w[0].publication_key() < w[1].publication_key()));
        let mut by_enrolment: Vec<usize> = Vec::new();
        for (_, ring) in &mut rings {
            by_enrolment.push(positions(std::slice::from_mut(ring), &rot.grants)[0]);
        }
        assert!(!ascending(&by_enrolment), "{by_enrolment:?}");
    }
}

/// The grants a custodian holds for one epoch of a partition: every device's current grant, and the older grants issued
/// before them (a re-grant after a generation bump leaves the earlier grant behind).
fn custodian_history(steward: &Steward, st: &PartitionState, ids: &[String]) -> Vec<EpochGrant> {
    let mut stored = Vec::new();
    for round in 0..2u64 {
        for (i, id) in ids.iter().enumerate() {
            let seq = LEDGER + round * 1000 + i as u64;
            stored.push(
                st.grant_epoch(&steward.realm, &steward.key, seq, id, 1)
                    .unwrap(),
            );
        }
    }
    stored
}

#[test]
fn a_device_finds_its_own_newest_grant_among_older_genuine_grants_of_the_same_slot() {
    // Sixty-three other devices, each with an old grant and a re-grant in the same slot, and one device whose grant is
    // the newest of all. The store offers everything it holds, the device's own grant last.
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let seed = *DeviceSealKey::generate().unwrap().to_bytes();
    let mut ring = steward.keyring(DeviceSealKey::from_bytes(seed));
    let others: Vec<String> = (0..63).map(|i| format!("other-{i:02}")).collect();
    for id in &others {
        steward
            .enrol(&mut st, id, DeviceSealKey::generate().unwrap().public())
            .unwrap();
    }
    steward.enrol(&mut st, "device-a", ring.public()).unwrap();
    let mut stored = custodian_history(&steward, &st, &others);
    assert_eq!(stored.len(), 126, "more than the 64 the device considers");
    stored.push(
        st.grant_epoch(&steward.realm, &steward.key, LEDGER + 5000, "device-a", 1)
            .unwrap(),
    );

    let report = ring.accept_all(&stored).unwrap();
    assert_eq!(report.accepted, 1);
    assert_eq!(report.not_for_this_device, 63);
    assert_eq!(report.not_considered, 127 - 64);
    assert!(ring.holds(&st.id(), 1));

    // The same store, with the 64 authentic grants of other partitions put ahead of it as well: other slots have their own
    // allowance.
    let mut kitchen = steward.state_of(PartitionKind::household_shared("kitchen").unwrap());
    let kitchen_ids: Vec<String> = (0..32).map(|i| format!("k-{i:02}")).collect();
    for id in &kitchen_ids {
        steward
            .enrol(
                &mut kitchen,
                id,
                DeviceSealKey::generate().unwrap().public(),
            )
            .unwrap();
    }
    let mut other_slots = custodian_history(&steward, &kitchen, &kitchen_ids);
    assert_eq!(other_slots.len(), 64);
    other_slots.extend(stored.iter().cloned());
    let mut fresh = steward.keyring(DeviceSealKey::from_bytes(seed));
    let report = fresh.accept_all(&other_slots).unwrap();
    assert_eq!(report.accepted, 1);
    assert!(fresh.holds(&st.id(), 1));
}
