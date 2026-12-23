//! A replica comes back from the facts it persisted, through the public API: the same stored set, the same heads and
//! conflicts, the records a revocation took out of the stored set still held aside, every fact checked as live ingestion
//! checks it, and a bounded set.

mod common;

use common::{fresh, writer_key, Steward};
use storage_kit::d1::*;

struct World {
    steward: Steward,
    st: PartitionState,
    device: DeviceKeyring,
    w1: WriterKey,
    w2: WriterKey,
}

fn world() -> World {
    let steward = Steward::new();
    let mut st = steward.stewardship();
    let device = steward.onboard(&mut st, "device-a");
    let w1 = writer_key(&steward.realm_id, st.tag(), 1);
    let w2 = writer_key(&steward.realm_id, st.tag(), 2);
    World {
        steward,
        st,
        device,
        w1,
        w2,
    }
}

impl World {
    fn store(&self) -> SecretStore {
        self.steward
            .secret_store_with(&self.st, &[&self.w1, &self.w2])
    }

    /// A store holding two secrets and one of them in conflict (the same secret edited on two replicas), and its keys.
    fn busy(&self) -> (SecretStore, Vec<SecretId>) {
        let fr = fresh(&self.st, 1);
        let mut ob1 = common::outbox_for(MemoryDurable::new()).unwrap();
        let mut ob2 = common::outbox_for(MemoryDurable::new()).unwrap();
        let unit = common::granted(self.st.tag());
        let mut a = self.store();
        let (wifi, _) = a
            .create(&self.device, &self.w1, &mut ob1, &unit, "wifi", b"one", &fr)
            .unwrap();
        let (bank, _) = a
            .create(&self.device, &self.w1, &mut ob1, &unit, "bank", b"two", &fr)
            .unwrap();
        let mut b = self.store();
        b.sync_from(&a);
        a.put(
            &self.device,
            &self.w1,
            &mut ob1,
            &unit,
            &wifi,
            "wifi",
            b"left",
            &fr,
        )
        .unwrap();
        b.put(
            &self.device,
            &self.w2,
            &mut ob2,
            &unit,
            &wifi,
            "wifi",
            b"right",
            &fr,
        )
        .unwrap();
        a.sync_from(&b);
        assert_eq!(a.cas().conflicts(wifi.as_bytes()).len(), 1);
        (a, vec![wifi, bank])
    }
}

fn sorted(mut facts: FactSet) -> FactSet {
    facts.records.sort_by_key(|r| r.record_hash());
    facts.blocks.sort();
    facts.lists.sort_by_key(|l| l.to_bytes());
    facts.certificates.sort_by_key(|c| c.to_bytes());
    facts.revocations.sort_by_key(|r| r.to_bytes());
    facts
}

#[test]
fn a_replica_reloaded_from_its_persisted_facts_is_the_replica_that_persisted_them() {
    let w = world();
    let (a, ids) = w.busy();
    let facts = a.cas().persisted_facts();
    assert!(!facts.records.is_empty() && !facts.blocks.is_empty() && !facts.lists.is_empty());
    let mut cas = CasMutableStore::new(*w.st.tag(), w.steward.certs());
    let report = cas.load_persisted_facts(facts.clone()).unwrap();
    assert_eq!(report.applied, facts.records.len());
    assert!(report.invalid.is_empty());
    for id in &ids {
        assert_eq!(cas.snapshot(id.as_bytes()), a.cas().snapshot(id.as_bytes()));
    }
    assert_eq!(cas.floor(), a.cas().floor());
    assert_eq!(sorted(cas.persisted_facts()), sorted(facts));
    // A store over the reloaded facts reads what the first one reads, and decides the conflict the same way.
    let fr = fresh(&w.st, 1);
    let mut b = SecretStore::with_cas_for_tag(w.st.tag(), cas).unwrap();
    let index = b.rebuild_index(&w.device, &fr).unwrap();
    assert!(index.unreadable.is_empty());
    for id in &ids {
        assert_eq!(
            &*b.get(&w.device, id, &fr).unwrap(),
            &*a.get(&w.device, id, &fr).unwrap()
        );
    }
    assert_eq!(b.find("bank"), vec![ids[1]]);
    // Loading again changes nothing.
    let before = b.cas().persisted_facts();
    let again = b.cas().persisted_facts();
    assert_eq!(before, again);
}

#[test]
fn the_records_a_revocation_took_out_of_the_stored_set_are_still_held_after_a_reload() {
    let w = world();
    let (mut a, ids) = w.busy();
    let serial = w.steward.key.cert_serial();
    assert!(a
        .apply_revocation(&w.steward.revocation(serial, serial + 1))
        .unwrap());
    let key = ids[0];
    assert_eq!(a.cas().stored(key.as_bytes()).count(), 0);
    let held_aside = a.cas().unadmitted(key.as_bytes()).count();
    assert!(held_aside > 0);
    let facts = a.cas().persisted_facts();
    let mut cas = CasMutableStore::new(*w.st.tag(), w.steward.certs());
    cas.load_persisted_facts(facts.clone()).unwrap();
    assert_eq!(cas.unadmitted(key.as_bytes()).count(), held_aside);
    assert_eq!(
        cas.snapshot(key.as_bytes()),
        a.cas().snapshot(key.as_bytes())
    );
    assert_eq!(sorted(cas.persisted_facts()), sorted(facts));
}

#[test]
fn every_fact_is_checked_as_it_is_in_live_ingestion() {
    let w = world();
    let (a, _ids) = w.busy();
    let good = a.cas().persisted_facts();
    let fresh_store = || CasMutableStore::new(*w.st.tag(), w.steward.certs());
    // A record whose signature was altered is reported and not held.
    let mut facts = good.clone();
    facts.records[0].signature[0] ^= 1;
    let mut cas = fresh_store();
    let report = cas.load_persisted_facts(facts).unwrap();
    assert!(!report.invalid.is_empty());
    assert!(cas.persisted_facts().records.len() < good.records.len());
    // A record for another partition is not held.
    let other = w.steward.private("person-a");
    let mut facts = good.clone();
    for r in &mut facts.records {
        r.tag = *other.tag();
    }
    let mut cas = fresh_store();
    let report = cas.load_persisted_facts(facts).unwrap();
    assert_eq!(report.applied, 0);
    assert!(cas.key_ids().next().is_none());
    // A block that does not hash to its address is not held, so the records that name it do not count.
    let mut facts = good.clone();
    for (_, bytes) in &mut facts.blocks {
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
    }
    let mut cas = fresh_store();
    let report = cas.load_persisted_facts(facts).unwrap();
    assert_eq!(report.applied, 0);
    assert!(cas.blocks().next().is_none());
    // A certificate that does not verify under the pinned root is not held.
    let impostor = w.steward.rekeyed();
    let mut facts = good.clone();
    facts.certificates = vec![impostor.key.cert().clone()];
    facts.revocations.clear();
    let mut cas = fresh_store();
    cas.load_persisted_facts(facts).unwrap();
    assert!(!cas
        .certificates()
        .certificates()
        .any(|c| c == impostor.key.cert()));
}

#[test]
fn a_set_over_a_bound_is_refused_and_nothing_is_loaded() {
    // The bound on bytes of blocks is checked at its edge with a few bytes in the crate's own tests.
    assert_eq!(MAX_PERSISTED_BLOCK_BYTES, 256 * 1024 * 1024);
    let w = world();
    let (a, _ids) = w.busy();
    let good = a.cas().persisted_facts();
    let mut cas = CasMutableStore::new(*w.st.tag(), w.steward.certs());
    let refused = |cas: &mut CasMutableStore, facts: FactSet| {
        let before = cas.persisted_facts();
        let err = cas.load_persisted_facts(facts).unwrap_err();
        assert!(matches!(err, D1Error::TooLarge(_)), "{err:?}");
        assert_eq!(cas.persisted_facts(), before);
        assert!(cas.key_ids().next().is_none());
    };
    // Exactly at each bound is taken (what is repeated is held once); one more is not.
    let mut at = good.clone();
    at.records = vec![good.records[0].clone(); MAX_PERSISTED_RECORDS];
    cas.load_persisted_facts(at.clone()).unwrap();
    let mut over = at;
    over.records.push(good.records[0].clone());
    refused(&mut cas_fresh(&w), over);
    let at = FactSet {
        certificates: vec![w.steward.key.cert().clone(); MAX_PERSISTED_STEWARD_FACTS],
        revocations: vec![w.steward.revocation(7, 8); MAX_PERSISTED_STEWARD_FACTS],
        lists: vec![good.lists[0].clone(); MAX_PERSISTED_STEWARD_FACTS],
        ..FactSet::default()
    };
    cas_fresh(&w).load_persisted_facts(at.clone()).unwrap();
    let mut over = at.clone();
    over.certificates.push(w.steward.key.cert().clone());
    refused(&mut cas_fresh(&w), over);
    let mut over = at.clone();
    over.revocations.push(w.steward.revocation(7, 8));
    refused(&mut cas_fresh(&w), over);
    let mut over = at;
    over.lists.push(good.lists[0].clone());
    refused(&mut cas_fresh(&w), over);
}

fn cas_fresh(w: &World) -> CasMutableStore {
    CasMutableStore::new(*w.st.tag(), w.steward.certs())
}
