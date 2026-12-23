//! One replica has one set of certificate facts. The device keyring and every partition store read and extend the same
//! `SharedCertStore`, so a certificate or a revocation that one of them learns is known to all of them: whichever holder
//! learns each of three facts, in every order, every holder ends where holders that each learned the same facts directly
//! end, and a holder that has not yet taken a fact into account answers fail closed.

mod common;

use common::{fresh, pubkey, signer, writer_key, Steward, LEDGER};
use storage_kit::d1::*;

const SEED: [u8; 32] = [0x42; 32];

/// What the replica says, in a form that can be compared.
#[derive(Debug, PartialEq, Eq)]
struct Observed {
    ring_holds: bool,
    ring_latest: Option<u64>,
    revoked: (bool, bool),
    a: (Option<u64>, Snapshot),
    b: (Option<u64>, Snapshot),
    b_unchecked: usize,
}

/// The facts the replica learns, by name.
#[derive(Clone, Copy, Debug)]
enum Fact {
    /// Certificate 2, the sibling steward's.
    Cert2,
    /// The root revokes certificate 1, the one the grant and A's list are signed under.
    Revoke1,
    /// The root revokes certificate 2, the one B's list is signed under.
    Revoke2,
}

/// One replica: a keyring that holds the epoch-1 grant, a store A with a list under certificate 1, a store B with a list
/// under certificate 2 (a certificate nobody holds yet).
struct Replica {
    ring: DeviceKeyring,
    a: SecretStore,
    b: SecretStore,
}

struct World {
    steward: Steward,
    sibling: Steward,
    st_a: PartitionState,
    st_b: PartitionState,
    grant: EpochGrant,
    list_a: WriterList,
    list_b: WriterList,
}

impl World {
    fn new() -> Self {
        let steward = Steward::new();
        let sibling = steward.sibling();
        let mut st_a = steward.stewardship();
        let st_b = steward.private("someone");
        let seal = DeviceSealKey::from_bytes(SEED);
        steward.enrol(&mut st_a, "device-a", seal.public()).unwrap();
        let grant = st_a
            .grant_epoch(&steward.realm, &steward.key, LEDGER, "device-a", 1)
            .unwrap();
        let wa = writer_key(&steward.realm_id, st_a.tag(), 1);
        let wb = writer_key(&steward.realm_id, st_b.tag(), 1);
        let list_a = WriterList::issue(
            &steward.key,
            &steward.realm_id,
            st_a.tag(),
            1,
            &[pubkey(&wa)],
        )
        .unwrap();
        let list_b = WriterList::issue(
            &sibling.key,
            &steward.realm_id,
            st_b.tag(),
            1,
            &[pubkey(&wb)],
        )
        .unwrap();
        World {
            steward,
            sibling,
            st_a,
            st_b,
            grant,
            list_a,
            list_b,
        }
    }

    /// A replica whose three holders share one set of certificate facts.
    fn shared(&self) -> Replica {
        let handle = SharedCertStore::new(self.steward.certs());
        let mut ring =
            DeviceKeyring::with_certificates(DeviceSealKey::from_bytes(SEED), handle.clone());
        let mut a = SecretStore::new(&self.st_a, handle.clone());
        let mut b = SecretStore::new(&self.st_b, handle.clone());
        self.load(&mut ring, &mut a, &mut b);
        assert!(ring
            .certificate_handle()
            .ptr_eq(a.cas().certificate_handle()));
        assert!(ring
            .certificate_handle()
            .ptr_eq(b.cas().certificate_handle()));
        Replica { ring, a, b }
    }

    /// The same holders, each with certificate facts of its own.
    fn separate(&self) -> Replica {
        let mut ring = DeviceKeyring::new(DeviceSealKey::from_bytes(SEED), self.steward.vk());
        ring.add_certificate(self.steward.key.cert()).unwrap();
        let mut a = SecretStore::new(&self.st_a, self.steward.certs());
        let mut b = SecretStore::new(&self.st_b, self.steward.certs());
        self.load(&mut ring, &mut a, &mut b);
        Replica { ring, a, b }
    }

    fn load(&self, ring: &mut DeviceKeyring, a: &mut SecretStore, b: &mut SecretStore) {
        assert_eq!(ring.accept(&self.grant).unwrap(), GrantOutcome::Accepted);
        a.add_writer_list(&self.list_a).unwrap();
        assert_eq!(b.add_writer_list(&self.list_b).unwrap(), ListAdded::New);
        assert_eq!(a.cas().floor(), Some(1));
        assert_eq!(b.cas().floor(), None, "certificate 2 is not held yet");
        assert_eq!(b.cas().unchecked_lists_len(), 1);
    }

    fn cert2(&self) -> StewardCert {
        self.sibling.key.cert().clone()
    }

    fn revoke(&self, serial: u32) -> StewardCertRevocation {
        self.steward.revocation(serial, serial + 1)
    }

    /// Hand `fact` to one holder (0 the keyring, 1 store A, 2 store B).
    fn learn(&self, r: &mut Replica, holder: usize, fact: Fact) {
        match (holder, fact) {
            (0, Fact::Cert2) => drop(r.ring.add_certificate(&self.cert2()).unwrap()),
            (1, Fact::Cert2) => drop(r.a.add_certificate(&self.cert2()).unwrap()),
            (_, Fact::Cert2) => drop(r.b.add_certificate(&self.cert2()).unwrap()),
            (0, Fact::Revoke1) => drop(r.ring.apply_revocation(&self.revoke(1)).unwrap()),
            (1, Fact::Revoke1) => drop(r.a.apply_revocation(&self.revoke(1)).unwrap()),
            (_, Fact::Revoke1) => drop(r.b.apply_revocation(&self.revoke(1)).unwrap()),
            (0, Fact::Revoke2) => drop(r.ring.apply_revocation(&self.revoke(2)).unwrap()),
            (1, Fact::Revoke2) => drop(r.a.apply_revocation(&self.revoke(2)).unwrap()),
            (_, Fact::Revoke2) => drop(r.b.apply_revocation(&self.revoke(2)).unwrap()),
        }
    }

    fn observe(&self, r: &Replica) -> Observed {
        let name = self.st_a.id();
        Observed {
            ring_holds: r.ring.holds(&name, 1),
            ring_latest: r.ring.latest_epoch(&name),
            revoked: (
                r.ring.certificates().is_revoked(1),
                r.ring.certificates().is_revoked(2),
            ),
            a: (r.a.cas().floor(), r.a.cas().snapshot(&[0; 16])),
            b: (r.b.cas().floor(), r.b.cas().snapshot(&[0; 16])),
            b_unchecked: r.b.cas().unchecked_lists_len(),
        }
    }
}

fn orders() -> Vec<Vec<Fact>> {
    let all = [Fact::Cert2, Fact::Revoke1, Fact::Revoke2];
    let mut out = Vec::new();
    for i in 0..3 {
        for j in 0..3 {
            for k in 0..3 {
                if i != j && j != k && i != k {
                    out.push(vec![all[i], all[j], all[k]]);
                }
            }
        }
    }
    out
}

#[test]
fn a_fact_learned_by_one_holder_is_seen_by_all_in_every_order_and_whoever_learns_it() {
    let w = World::new();
    let mut runs = 0;
    let mut states = 0;
    for order in orders() {
        // Which holder learns each of the three facts: every assignment.
        for assign in 0..27usize {
            let who = [assign % 3, (assign / 3) % 3, assign / 9];
            let mut shared = w.shared();
            // Holders that each learned the same facts, one by one, directly: what the shared replica must equal.
            let mut direct = w.separate();
            for (n, fact) in order.iter().enumerate() {
                w.learn(&mut shared, who[n], *fact);
                // The facts are visible to every holder at once through the shared handle ...
                let (revoked_1, revoked_2) = (
                    order[..=n].iter().any(|f| matches!(f, Fact::Revoke1)),
                    order[..=n].iter().any(|f| matches!(f, Fact::Revoke2)),
                );
                assert_eq!(
                    (
                        shared.ring.certificates().is_revoked(1),
                        shared.ring.certificates().is_revoked(2),
                        shared.a.cas().certificates().is_revoked(1),
                        shared.b.cas().certificates().is_revoked(2),
                    ),
                    (revoked_1, revoked_2, revoked_1, revoked_2),
                    "{order:?} {who:?} after {n}"
                );
                // ... the holder that learned it is up to date, and every other holder knows it is behind and answers fail
                // closed until it has taken the fact in.
                let behind = [
                    shared.ring.needs_certificate_sync(),
                    shared.a.cas().needs_certificate_sync(),
                    shared.b.cas().needs_certificate_sync(),
                ];
                for (h, is_behind) in behind.iter().enumerate() {
                    assert_eq!(*is_behind, h != who[n], "{order:?} {who:?} after {n}: {h}");
                }
                let floor = fresh(&w.st_a, 1).floor;
                if who[n] != 1 {
                    assert!(
                        !shared.a.cas().floor_is_fresh(&floor, floor.issued_at, true),
                        "a store that is behind reports its floor as not fresh"
                    );
                }
                if who[n] != 0 {
                    assert!(
                        !shared.ring.holds(&w.st_a.id(), 1),
                        "a keyring that is behind holds no key"
                    );
                    assert_eq!(shared.ring.latest_epoch(&w.st_a.id()), None);
                }
                // Bring the others up to date, and compare with holders that learned the fact on their own.
                shared.ring.sync_certificates();
                shared.a.sync_certificates();
                shared.b.sync_certificates();
                w.learn(&mut direct, 0, *fact);
                w.learn(&mut direct, 1, *fact);
                w.learn(&mut direct, 2, *fact);
                assert_eq!(
                    w.observe(&shared),
                    w.observe(&direct),
                    "{order:?} learned by {who:?} after {n} facts"
                );
                states += 1;
            }
            // Where it ends: nothing counts any more under the revoked certificates.
            let end = w.observe(&shared);
            assert!(!end.ring_holds);
            assert_eq!((end.a.0, end.b.0), (None, None));
            assert_eq!(end.b_unchecked, 0);
            runs += 1;
        }
    }
    assert_eq!((runs, states), (162, 486));
}

#[test]
fn a_store_that_is_behind_refuses_to_read_until_it_has_taken_the_fact_in_and_then_reads() {
    let mut ob = common::outbox_for(MemoryDurable::new()).unwrap();
    let w = World::new();
    let wa = writer_key(&w.steward.realm_id, w.st_a.tag(), 1);
    let mut r = w.shared();
    let mut ring2 = DeviceKeyring::with_certificates(
        DeviceSealKey::from_bytes(SEED),
        r.ring.certificate_handle().clone(),
    );
    assert_eq!(ring2.accept(&w.grant).unwrap(), GrantOutcome::Accepted);
    let fr = fresh(&w.st_a, 1);
    let id = SecretId::generate().unwrap();
    r.a.put(
        &ring2,
        &wa,
        &mut ob,
        &common::granted(w.st_a.tag()),
        &id,
        "secret",
        b"secret",
        &fr,
    )
    .unwrap();
    assert_eq!(&*r.a.get(&ring2, &id, &fr).unwrap(), b"secret");

    // The keyring learns of a certificate; the store has not taken it in, so a read fails closed.
    assert!(r.ring.add_certificate(&w.cert2()).is_ok());
    assert!(r.a.cas().needs_certificate_sync());
    assert_eq!(r.a.get(&ring2, &id, &fr).unwrap_err(), D1Error::StaleFloor);
    // So does the second keyring, which shares the handle.
    assert!(ring2.needs_certificate_sync());
    assert!(matches!(
        ring2.open(&r.a.replication_block(&id).unwrap()),
        Err(D1Error::KeyMissing(_))
    ));
    // Writing syncs first (it is an operation that changes the store), so it goes through.
    ring2.sync_certificates();
    r.a.put(
        &ring2,
        &wa,
        &mut ob,
        &common::granted(w.st_a.tag()),
        &id,
        "secret",
        b"newer",
        &fr,
    )
    .unwrap();
    assert!(!r.a.cas().needs_certificate_sync());
    assert_eq!(&*r.a.get(&ring2, &id, &fr).unwrap(), b"newer");

    // A revocation of the certificate the list is signed under, learned by another holder: the store, once it has taken it
    // in, has no floor and the secret cannot be read.
    r.b.apply_revocation(&w.revoke(1)).unwrap();
    assert_eq!(r.a.get(&ring2, &id, &fr).unwrap_err(), D1Error::StaleFloor);
    r.a.sync_certificates();
    assert_eq!(r.a.cas().floor(), None);
    assert_eq!(r.a.get(&ring2, &id, &fr).unwrap_err(), D1Error::StaleFloor);
}

#[test]
fn a_copy_of_a_store_is_a_replica_of_its_own_and_does_not_share_what_the_original_learns() {
    let w = World::new();
    let r = w.shared();
    let mut copy = r.a.cas().clone();
    assert!(!copy
        .certificate_handle()
        .ptr_eq(r.a.cas().certificate_handle()));
    copy.apply_revocation(&w.revoke(1)).unwrap();
    assert_eq!(copy.floor(), None);
    assert!(!r.a.cas().certificates().is_revoked(1));
    assert_eq!(r.a.cas().floor(), Some(1));
    assert!(!r.a.cas().needs_certificate_sync());
}

#[test]
fn a_keyring_that_is_behind_answers_fail_closed_and_takes_the_facts_in_when_it_accepts() {
    let w = World::new();
    let name = w.st_a.id();
    let tag = *w.st_a.tag();
    let mut r = w.shared();
    assert!(r.ring.holds(&name, 1));
    assert!(r.ring.granted_gen(&tag, 1).is_some());
    assert!(r.ring.seal(&name, 1, b"x").is_ok());

    // Store A learns a certificate: the keyring shares it but has not taken it in.
    r.a.add_certificate(&w.cert2()).unwrap();
    assert!(r.ring.needs_certificate_sync());
    assert!(!r.ring.holds(&name, 1));
    assert_eq!(r.ring.tag_of(&name), None);
    assert_eq!(r.ring.latest_epoch(&name), None);
    assert_eq!(r.ring.latest_epoch_for_tag(&tag), None);
    assert_eq!(r.ring.granted_gen(&tag, 1), None);
    assert!(matches!(
        r.ring.seal(&name, 1, b"x"),
        Err(D1Error::KeyMissing(_))
    ));

    // Accepting a grant takes the facts in first; so does accepting a batch.
    assert_eq!(r.ring.accept(&w.grant).unwrap(), GrantOutcome::Accepted);
    assert!(!r.ring.needs_certificate_sync());
    assert!(r.ring.holds(&name, 1));
    r.a.apply_revocation(&w.revoke(2)).unwrap();
    assert!(r.ring.needs_certificate_sync());
    let report = r.ring.accept_all(std::slice::from_ref(&w.grant)).unwrap();
    assert_eq!(report.accepted, 1);
    assert!(!r.ring.needs_certificate_sync());

    // A revocation another holder learned, and that this keyring has not seen: `apply_revocation` still acts on it.
    r.a.apply_revocation(&w.revoke(1)).unwrap();
    assert!(r.ring.needs_certificate_sync());
    let effect = r.ring.apply_revocation(&w.revoke(1)).unwrap();
    assert!(!effect.newly_revoked, "another holder learned it first");
    assert_eq!(
        effect.epochs_dropped, 1,
        "and the key it voids is dropped all the same"
    );
    assert!(!r.ring.needs_certificate_sync());
    assert!(!r.ring.holds(&name, 1));
}

#[test]
fn removing_a_writer_takes_in_the_facts_another_holder_learned_before_it_reads_the_floor() {
    let w = World::new();
    let mut st_b = w.st_b.clone();
    let seal = DeviceSealKey::from_bytes([0x77; 32]);
    w.steward
        .enrol(&mut st_b, "device-b", seal.public())
        .unwrap();
    let wb = writer_key(&w.steward.realm_id, st_b.tag(), 1);
    let mut r = w.shared();
    // B's list is under certificate 2, which the keyring learns: B has not taken it in, so it has no floor yet.
    r.ring.add_certificate(&w.cert2()).unwrap();
    assert!(r.b.cas().needs_certificate_sync());
    assert_eq!(r.b.cas().floor(), None);
    let (grants, removal) =
        r.b.revoke_device(
            &mut st_b,
            &w.steward.realm,
            &w.sibling.key,
            LEDGER,
            "device-b",
            &[pubkey(&wb)],
        )
        .unwrap();
    assert_eq!((grants.epoch_id, removal.list.epoch), (2, 2));
    assert_eq!(removal.removed, vec![pubkey(&wb)]);
    assert_eq!(r.b.cas().floor(), Some(2));
}

#[test]
fn settling_a_conflict_takes_in_the_facts_another_holder_learned_first() {
    let mut ob = common::outbox_for(MemoryDurable::new()).unwrap();
    let w = World::new();
    let wa = writer_key(&w.steward.realm_id, w.st_a.tag(), 1);
    let wb = writer_key(&w.steward.realm_id, w.st_a.tag(), 2);
    let list = WriterList::issue(
        &w.steward.key,
        &w.steward.realm_id,
        w.st_a.tag(),
        1,
        &[pubkey(&wa), pubkey(&wb)],
    )
    .unwrap();
    let handle = SharedCertStore::new(w.steward.certs());
    let mut ring =
        DeviceKeyring::with_certificates(DeviceSealKey::from_bytes(SEED), handle.clone());
    assert_eq!(ring.accept(&w.grant).unwrap(), GrantOutcome::Accepted);
    let mut other_ring =
        DeviceKeyring::with_certificates(DeviceSealKey::from_bytes([9; 32]), handle.clone());
    let mut a = SecretStore::new(&w.st_a, handle.clone());
    let mut b = SecretStore::new(&w.st_a, w.steward.certs());
    for s in [&mut a, &mut b] {
        s.add_writer_list(&list).unwrap();
    }
    let fr = fresh(&w.st_a, 1);
    let id = SecretId::generate().unwrap();
    a.put(
        &ring,
        &wa,
        &mut ob,
        &common::granted(w.st_a.tag()),
        &id,
        "secret",
        b"one",
        &fr,
    )
    .unwrap();
    b.sync_from(&a);
    a.put(
        &ring,
        &wa,
        &mut ob,
        &common::granted(w.st_a.tag()),
        &id,
        "secret",
        b"from-a",
        &fr,
    )
    .unwrap();
    b.put(
        &ring,
        &wb,
        &mut ob,
        &common::granted(w.st_a.tag()),
        &id,
        "secret",
        b"from-b",
        &fr,
    )
    .unwrap();
    a.sync_from(&b);
    let conflicts = a.cas().conflicts(id.as_bytes());
    assert_eq!(conflicts.len(), 1);

    // Another holder learns a certificate; `a` is behind, and settling the conflict takes it in first.
    other_ring.add_certificate(&w.cert2()).unwrap();
    assert!(a.cas().needs_certificate_sync());
    ring.sync_certificates();
    a.resolve_conflict(
        &ring,
        &wa,
        &mut ob,
        &common::granted(w.st_a.tag()),
        &id,
        &conflicts,
        "secret",
        b"merged",
        &fr,
    )
    .unwrap();
    assert!(a.cas().conflicts(id.as_bytes()).is_empty());
    assert!(!a.cas().needs_certificate_sync());
}

#[test]
fn a_hook_added_through_the_keyring_and_one_added_through_a_store_both_hear_a_clash_learned_by_a_third_holder(
) {
    let w = World::new();
    let mut r = w.shared();
    let heard: std::sync::Arc<std::sync::Mutex<Vec<&'static str>>> = Default::default();
    let (a, b) = (heard.clone(), heard.clone());
    r.ring
        .add_certificate_alert_hook(move |_| a.lock().unwrap().push("keyring"));
    r.a.cas()
        .certificate_handle()
        .add_alert_hook(move |_| b.lock().unwrap().push("store"));
    // A second valid certificate for the serial of the first, learned by store B: the serial is faulted for everyone.
    let key = signer();
    let seal = DeviceSealKey::generate().unwrap().public();
    let clash = StewardCert::issue(
        &w.steward.root,
        &w.steward.realm_id,
        1,
        &key.verifying_key(),
        &seal,
    )
    .unwrap();
    assert_eq!(
        r.b.add_certificate(&clash).unwrap(),
        CertAdded::SerialFaulted
    );
    assert_eq!(*heard.lock().unwrap(), vec!["keyring", "store"]);
    assert!(r.ring.certificates().is_faulted(1));
    assert!(r.a.cas().certificates().is_faulted(1));
}
