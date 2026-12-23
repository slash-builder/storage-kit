//! What a replica does with the facts it is given: apply, ask for what is missing, write, settle conflicts, rotate writers,
//! persist and reload, and read with a fresh floor.

use super::reference::to_st;
use super::scenarios;
use super::support::{anti_entropy, offer, Fact, World, F};
use crate::d1::error::D1Error;
use crate::d1::head::{
    ApplyOutcome, CasMutableStore, Dependency, EpochFloor, FactSet, HeadStatus, InvalidReason,
    Limits, ListAdded, ReadStatus, Rule, Verdict, WriterView, MAX_AGE_AWAY_SECS, MAX_AGE_HOME_SECS,
};
use crate::d1::mutable::CasUpdate;

fn spec() -> World {
    World::with_limits(Limits::SPEC)
}

fn facts_named<'a>(facts: &'a [F], names: &[&str]) -> Vec<&'a F> {
    names
        .iter()
        .map(|n| facts.iter().find(|f| f.name() == *n).expect(n))
        .collect()
}

fn scenario_facts(w: &World, id: &str) -> Vec<F> {
    scenarios::all(w)
        .into_iter()
        .find(|s| s.id == id)
        .unwrap()
        .facts
}

fn unbounded(w: &World) -> CasMutableStore {
    w.store(usize::MAX)
}

// ---- apply: what a record gets ----------------------------------------------------------------------------------

#[test]
fn apply_says_what_a_record_is_waiting_for_and_what_makes_it_invalid() {
    let w = World::new();
    let mut s = unbounded(&w);
    let w1 = w.list("W1", 1, "ab").mk();
    let r1 = w.rec("r1", "a", 1, 1, &[]).mk();
    let r2 = w.rec("r2", "a", 1, 2, &[&r1]).mk();
    let (addr, bytes, _, _) = r1.rec().companion.clone().unwrap();

    // Nothing is held: the writer list comes first.
    assert_eq!(
        s.apply(r1.rec().update.clone()),
        ApplyOutcome::Waiting(vec![Dependency::WriterList { epoch: 1 }])
    );
    offer(&mut s, &w1);
    assert_eq!(
        s.apply(r1.rec().update.clone()),
        ApplyOutcome::Waiting(vec![Dependency::Block(addr)])
    );
    s.add_block_bytes(&addr, &bytes);
    // The record that waited was buffered, so adding the block already stored it.
    assert_eq!(s.apply(r1.rec().update.clone()), ApplyOutcome::Known);
    // A child waits for its parent while the parent is unknown here.
    let mut other = unbounded(&w);
    offer(&mut other, &w1);
    let (_, b2, _, _) = r2.rec().companion.clone().unwrap();
    assert_eq!(
        other.apply_with_block(r2.rec().update.clone(), &b2),
        ApplyOutcome::Waiting(vec![Dependency::Parent(r1.rec().hash)])
    );
    assert_eq!(s.stored(&w.key_id).count(), 1);
    assert_eq!(s.status(&w.key_id), HeadStatus::Current);
}

#[test]
fn every_way_a_record_can_be_invalid_has_its_own_reason() {
    let w = World::new();
    let mut s = unbounded(&w);
    offer(&mut s, &w.list("W1", 1, "ab").mk());
    let r1 = w.rec("r1", "a", 1, 1, &[]).mk();
    offer(&mut s, &r1);
    let invalid = |s: &mut CasMutableStore, f: F| {
        let r = f.rec();
        match &r.companion {
            Some((_, bytes, _, _)) => s.apply_with_block(r.update.clone(), bytes),
            None => s.apply(r.update.clone()),
        }
    };
    let cases: Vec<(F, InvalidReason)> = vec![
        (
            w.rec("sig", "a", 1, 2, &[&r1]).bad_sig().mk(),
            InvalidReason::Signature,
        ),
        (w.rec("zero", "a", 1, 0, &[]).mk(), InvalidReason::Malformed),
        (
            w.rec("tag", "a", 1, 1, &[]).tag_u().mk(),
            InvalidReason::OtherPartition,
        ),
        (
            w.rec("hdr", "a", 1, 2, &[&r1]).block_epoch(2).mk(),
            InvalidReason::BlockHeader,
        ),
        (
            w.rec("hdrtag", "a", 1, 2, &[&r1]).block_tag_u().mk(),
            InvalidReason::BlockHeader,
        ),
        (
            w.rec("rev", "a", 1, 2, &[&r1]).rev(5).mk(),
            InvalidReason::Rev,
        ),
        (
            w.rec("seq", "a", 1, 3, &[&r1]).mk(),
            InvalidReason::WriterSequence,
        ),
        (
            w.rec("restart", "a", 1, 1, &[&r1]).mk(),
            InvalidReason::WriterSequence,
        ),
    ];
    for (f, why) in cases {
        assert_eq!(
            invalid(&mut s, f.clone()),
            ApplyOutcome::Invalid(why),
            "{}",
            f.name()
        );
    }
    // Nothing invalid was stored or buffered.
    assert_eq!(s.stored(&w.key_id).count(), 1);
    assert_eq!(s.waiting_len(), 0);
}

#[test]
fn a_record_whose_epoch_is_below_a_parents_is_invalid_and_one_more_than_the_largest_rev_overflows()
{
    let w = World::new();
    let mut s = unbounded(&w);
    offer(&mut s, &w.list("W1", 1, "ab").mk());
    offer(&mut s, &w.list("W2", 2, "ab").mk());
    let r1 = w.rec("r1", "a", 2, 1, &[]).mk();
    offer(&mut s, &r1);
    let down = w.rec("down", "b", 1, 1, &[&r1]).mk();
    let (_, bytes, _, _) = down.rec().companion.clone().unwrap();
    assert_eq!(
        s.apply_with_block(down.rec().update.clone(), &bytes),
        ApplyOutcome::Invalid(InvalidReason::EpochBelowParent)
    );

    // A parent at the largest rev cannot have a child: checked arithmetic, no panic. (No chain of that length can be built,
    // so the stored set handed to the rule is made by hand.)
    let writers = {
        let l = w.list("W1", 1, "a").mk();
        let Fact::List(l) = &*l else { unreachable!() };
        WriterView::build([&l.list].into_iter(), 16)
    };
    let blocks = {
        let child = w.rec("child", "a", 1, 2, &[]).mk();
        let (addr, bytes, _, _) = child.rec().companion.clone().unwrap();
        let mut m = std::collections::BTreeMap::new();
        m.insert(addr, crate::d1::head::HeldBlock::for_tests(&bytes));
        (m, child)
    };
    let parent = CasUpdate {
        rev: u64::MAX,
        ..w.rec("p", "a", 1, 1, &[]).mk().rec().update.clone()
    };
    let ph = [7u8; 32];
    let mut child = blocks.1.rec().update.clone();
    child.parents = vec![ph];
    child.rev = 5;
    let mut stored = std::collections::BTreeMap::new();
    stored.insert(ph, parent);
    let rule = Rule {
        tag: &w.tag,
        writers: &writers,
        blocks: &blocks.0,
        staged: &std::collections::BTreeMap::new(),
    };
    assert!(matches!(
        rule.check(&child, &stored),
        Verdict::Bad(InvalidReason::RevOverflow)
    ));
}

// ---- blocks and lists --------------------------------------------------------------------------------------------

#[test]
fn block_bytes_are_held_only_if_they_hash_to_the_address_are_for_this_partition_and_a_held_record_names_them(
) {
    let w = World::new();
    let mut s = unbounded(&w);
    offer(&mut s, &w.list("W1", 1, "a").mk());
    // A record that waits for its block (it is kept in the buffer, and it names the address).
    let r1 = w
        .rec("r1", "a", 1, 1, &[])
        .detached(w.good_block("x", &w.tag, 1).0)
        .mk();
    let (addr, good) = w.good_block("x", &w.tag, 1);
    let bad = w.block_bytes(&w.tag, 1, "y");
    use crate::d1::head::BlockAdded::*;
    // No record names it yet: the block is not held, however good its bytes.
    assert_eq!(s.add_block_bytes(&addr, &good), Unreferenced);
    assert!(s.block_bytes(&addr).is_none());
    assert_eq!(
        s.apply(r1.rec().update.clone()),
        ApplyOutcome::Waiting(vec![Dependency::Block(addr)])
    );
    // Now one does. Wrong bytes, or bytes that are not a block, or a block of another partition, are discarded and the
    // record keeps waiting.
    assert_eq!(s.add_block_bytes(&addr, &bad), Discarded);
    assert!(s.block_bytes(&addr).is_none());
    assert_eq!(s.add_block_bytes(&addr, &[1, 2, 3]), Discarded);
    let (other_addr, other_bytes) = w.good_block("x", &w.other_tag, 1);
    assert_eq!(s.add_block_bytes(&other_addr, &other_bytes), Discarded);
    assert_eq!(s.waiting_len(), 1);
    assert_eq!(s.add_block_bytes(&addr, &good), Held);
    assert_eq!(s.add_block_bytes(&addr, &good), Known);
    assert_eq!(s.block_bytes(&addr), Some(&good[..]));
    assert_eq!(
        s.stored(&w.key_id).count(),
        1,
        "the record that waited is stored"
    );
    // Bytes whose hash is right but that are not a block are not kept either.
    let junk = b"not a block".to_vec();
    assert_eq!(
        s.add_block_bytes(blake3::hash(&junk).as_bytes(), &junk),
        Discarded
    );
    assert_eq!(s.blocks().count(), 1);
}

#[test]
fn a_list_is_held_by_what_it_says_and_the_smaller_signature_is_kept() {
    // The list and a second valid signature over its body come from the independent known-answer vectors, signed under
    // a steward certificate those vectors also hold.
    let kat: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../tests/vectors/d1_record_and_list_kat.json"
    ))
    .unwrap();
    let hx = |v: &serde_json::Value| hex::decode(v.as_str().unwrap()).unwrap();
    let realm_id: [u8; 32] = hx(&kat["realm_id"]).try_into().unwrap();
    let root = crate::d1::cert::RealmRoot::from_bytes(
        &hx(&kat["realm_root_pub"]).try_into().unwrap(),
        realm_id,
    )
    .unwrap();
    let cert = crate::d1::cert::StewardCert::from_bytes(&hx(&kat["steward_cert"])).unwrap();
    let tag = crate::d1::keys::PartitionTag::from_bytes(hx(&kat["tag"]).try_into().unwrap());
    let fresh = || {
        let mut certs = crate::d1::cert::CertStore::new(root);
        certs.add_certificate(&cert).unwrap();
        CasMutableStore::new(tag, certs)
    };
    let list =
        crate::d1::writer_list::WriterList::from_bytes(&hx(&kat["lists"][1]["wire"])).unwrap();
    let mut alt = list.clone();
    alt.signature = hx(&kat["lists"][1]["alt_signature"]).try_into().unwrap();
    assert_ne!(alt.signature, list.signature);
    let smaller = std::cmp::min(alt.signature, list.signature);

    let (mut s, mut t) = (fresh(), fresh());
    assert_eq!(s.add_list(&list).unwrap(), ListAdded::New);
    assert_eq!(s.add_list(&list).unwrap(), ListAdded::AlreadyHeld);
    assert_eq!(s.floor(), Some(1));
    // The same body under another valid signature is the same list: one fact, the smaller signature kept, whichever
    // arrived first.
    assert_eq!(s.add_list(&alt).unwrap(), ListAdded::AlreadyHeld);
    assert_eq!(t.add_list(&alt).unwrap(), ListAdded::New);
    assert_eq!(t.add_list(&list).unwrap(), ListAdded::AlreadyHeld);
    for st in [&s, &t] {
        let facts = st.offered_facts();
        assert_eq!(facts.lists.len(), 1);
        assert_eq!(facts.lists[0].signature, smaller);
    }
    assert_eq!(s.snapshot(&[0; 16]), t.snapshot(&[0; 16]));

    // Two signatures that both verify, held before their certificate: each is its own entry until the certificate arrives,
    // and then they are one list under the smaller signature, whichever order they and the certificate came in.
    for order in [[&list, &alt], [&alt, &list]] {
        let mut u = CasMutableStore::new(tag, crate::d1::cert::CertStore::new(root));
        for l in order {
            assert_eq!(u.add_list(l).unwrap(), ListAdded::New);
        }
        assert_eq!(u.unchecked_lists_len(), 2);
        u.add_certificate(&cert).unwrap();
        assert_eq!(u.unchecked_lists_len(), 0);
        let facts = u.offered_facts();
        assert_eq!(facts.lists.len(), 1);
        assert_eq!(facts.lists[0].signature, smaller);
        assert_eq!(u.snapshot(&[0; 16]), s.snapshot(&[0; 16]));
    }

    // A list that can never count is refused and changes nothing.
    let before = s.snapshot(&[0; 16]);
    let mut changed = list.clone();
    changed.epoch = 2;
    assert_eq!(s.add_list(&changed).unwrap_err(), D1Error::BadSignature);
    let mut other_realm = list.clone();
    other_realm.realm_id = [9; 32];
    assert!(matches!(
        s.add_list(&other_realm),
        Err(D1Error::InvalidWriterList(_))
    ));
    let mut other_tag = list.clone();
    other_tag.tag = crate::d1::keys::PartitionTag::from_bytes([1; 16]);
    assert!(matches!(
        s.add_list(&other_tag),
        Err(D1Error::InvalidWriterList(_))
    ));
    assert_eq!(s.snapshot(&[0; 16]), before);
}

// ---- lists whose certificate is not held -------------------------------------------------------------------------

/// The wire bytes of a list fact.
fn wire(f: &F) -> Vec<u8> {
    match &**f {
        Fact::List(l) => l.list.to_bytes(),
        _ => panic!("{} is not a list", f.name()),
    }
}

/// Every order of `items`.
fn orders<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
    if items.len() <= 1 {
        return vec![items.to_vec()];
    }
    let mut out = Vec::new();
    for i in 0..items.len() {
        let mut rest = items.to_vec();
        let first = rest.remove(i);
        for mut tail in orders(&rest) {
            tail.insert(0, first.clone());
            out.push(tail);
        }
    }
    out
}

/// The certificate, the list that verifies under it, and two copies of its content whose signatures do not (one sorts
/// before every signature and one after).
fn list_and_copies(w: &World) -> [F; 4] {
    [
        w.cert("E10bC1"),
        w.list("W1", 1, "ab").cert("E10bC1").mk(),
        w.list("W1low", 1, "ab").cert("E10bC1").zero_sig().mk(),
        w.list("W1high", 1, "ab").cert("E10bC1").max_sig().mk(),
    ]
}

#[test]
fn a_copy_of_a_list_whose_signature_does_not_verify_never_takes_the_place_of_the_list_that_does() {
    let w = World::new();
    let facts = list_and_copies(&w);
    let (genuine, low, high) = (wire(&facts[1]), wire(&facts[2]), wire(&facts[3]));
    assert!(
        low < genuine && genuine < high,
        "the copies sort on both sides"
    );
    let all = orders(&facts);
    assert_eq!(all.len(), 24);
    for order in &all {
        for cap in [usize::MAX, 0] {
            let mut s = w.store(cap);
            for f in order {
                offer(&mut s, f);
            }
            let names: Vec<&str> = order.iter().map(|f| f.name()).collect();
            // Compared by full bytes: the list held is the one that verifies, byte for byte.
            let held: Vec<Vec<u8>> = s
                .snapshot(&w.key_id)
                .steward_facts
                .into_iter()
                .filter(|b| b[0] == b'L')
                .map(|b| b[1..].to_vec())
                .collect();
            assert_eq!(held, vec![genuine.clone()], "{names:?}");
            let offered: Vec<Vec<u8>> = s
                .offered_facts()
                .lists
                .iter()
                .map(|l| l.to_bytes())
                .collect();
            assert_eq!(offered, vec![genuine.clone()], "{names:?}");
            assert_eq!(s.unchecked_lists_len(), 0, "{names:?}");
            assert_eq!(s.floor(), Some(1), "{names:?}");
            assert_eq!(s.writers_at(1).unwrap().len(), 2, "{names:?}");
        }
    }
}

#[test]
fn a_list_whose_certificate_is_not_held_is_held_unchecked_by_every_distinct_signature_and_is_not_offered(
) {
    let w = World::new();
    let [c1, genuine, low, high] = list_and_copies(&w);
    let mut s = unbounded(&w);
    for f in [&low, &genuine, &high] {
        assert_eq!(
            s.add_list(match &**f {
                Fact::List(l) => &l.list,
                _ => unreachable!(),
            })
            .unwrap(),
            ListAdded::New
        );
    }
    // Three entries for one body: none stands in for another.
    assert_eq!(s.unchecked_lists_len(), 3);
    assert_eq!(s.floor(), None, "unchecked lists count for nothing");
    let held: Vec<Vec<u8>> = s
        .snapshot(&w.key_id)
        .steward_facts
        .iter()
        .filter(|b| b[0] == b'L')
        .map(|b| b[1..].to_vec())
        .collect();
    assert_eq!(held.len(), 3);
    // The same bytes again are the same entry.
    assert_eq!(s.add_list(&as_list(&low)).unwrap(), ListAdded::AlreadyHeld);
    assert_eq!(s.unchecked_lists_len(), 3);
    // Not offered: a peer that takes everything offered gets no list, and a peer that holds the certificate is not given
    // one to check.
    assert!(s.offered_facts().lists.is_empty());
    let mut peer = unbounded(&w);
    offer(&mut peer, &c1);
    peer.sync_from(&s);
    assert_eq!(peer.snapshot(&w.key_id).floor, 0);
    assert_eq!(peer.unchecked_lists_len(), 0);
    // Not persisted: a store rebuilt from what this one persists holds none of them and counts nothing; the lists are
    // offered again, with their certificate, after a restart.
    let persisted = s.persisted_facts();
    assert!(persisted.lists.is_empty());
    let mut reloaded = unbounded(&w);
    reloaded.import_facts(persisted);
    assert_eq!(reloaded.unchecked_lists_len(), 0);
    // The certificate arrives: the two that do not verify are dropped, the other counts, and it is now offered.
    offer(&mut s, &c1);
    assert_eq!(s.unchecked_lists_len(), 0);
    assert_eq!(s.floor(), Some(1));
    let offered: Vec<Vec<u8>> = s
        .offered_facts()
        .lists
        .iter()
        .map(|l| l.to_bytes())
        .collect();
    assert_eq!(offered, vec![wire(&genuine)]);
    offer(&mut reloaded, &c1);
    offer(&mut reloaded, &genuine);
    assert_eq!(reloaded.snapshot(&w.key_id), s.snapshot(&w.key_id));
    // After that a copy that does not verify is refused at the door and changes nothing.
    let before = s.snapshot(&w.key_id);
    for f in [&low, &high] {
        let list = match &**f {
            Fact::List(l) => &l.list,
            _ => unreachable!(),
        };
        assert_eq!(s.add_list(list).unwrap_err(), D1Error::BadSignature);
    }
    assert_eq!(s.snapshot(&w.key_id), before);
    // A peer that holds the certificate is offered the list that verifies, and takes it.
    peer.sync_from(&s);
    assert_eq!(peer.floor(), Some(1));
    assert_eq!(peer.snapshot(&w.key_id), s.snapshot(&w.key_id));
}

#[test]
fn an_unchecked_list_waits_for_its_own_certificate_and_another_certificate_does_not_check_it() {
    let w = World::new();
    let [c1, genuine, low, _] = list_and_copies(&w);
    // A list under a certificate nobody holds (serial 99), beside lists under the certificate that arrives.
    let other = w.list("W1x", 1, "ab").cert("CX").mk();
    let mut s = unbounded(&w);
    for f in [&other, &genuine, &low] {
        offer(&mut s, f);
    }
    assert_eq!(s.unchecked_lists_len(), 3);
    offer(&mut s, &c1);
    // The two lists under the arriving certificate were checked (one counts, one is dropped); the other still waits, held
    // under its bytes and still not offered.
    assert_eq!(s.unchecked_lists_len(), 1);
    assert!(s
        .snapshot(&w.key_id)
        .steward_facts
        .contains(&[&b"L"[..], &wire(&other)].concat()));
    assert_eq!(s.offered_facts().lists.len(), 1);
    assert_eq!(s.floor(), Some(1));
}

#[test]
fn the_room_for_unchecked_lists_keeps_the_smallest_signatures_per_body_and_drops_the_oldest_per_serial_and_in_all(
) {
    let limits = Limits {
        max_unchecked: 4,
        max_unchecked_per_body: 2,
        max_unchecked_per_serial: 3,
        ..super::support::SCALED
    };
    let w = World::with_limits(limits);
    let [c1, genuine, low, high] = list_and_copies(&w);
    let mut s = unbounded(&w);
    // One body: the two smallest signatures are held whatever the order; a larger one is refused.
    assert_eq!(s.add_list(&as_list(&low)).unwrap(), ListAdded::New);
    assert_eq!(s.add_list(&as_list(&high)).unwrap(), ListAdded::New);
    assert_eq!(
        s.add_list(&as_list(&genuine)).unwrap(),
        ListAdded::New,
        "it displaces the largest"
    );
    assert_eq!(s.unchecked_lists_len(), 2);
    assert_eq!(s.add_list(&as_list(&high)).unwrap(), ListAdded::Full);
    let held = |s: &CasMutableStore| -> Vec<Vec<u8>> {
        s.snapshot(&w.key_id)
            .steward_facts
            .iter()
            .filter(|b| b[0] == b'L')
            .map(|b| b[1..].to_vec())
            .collect()
    };
    let mut both = vec![wire(&low), wire(&genuine)];
    both.sort();
    assert_eq!(held(&s), both);
    // Per serial: lists for other bodies under the same certificate; at three, the oldest of them goes for the next.
    for epoch in 2..=4u64 {
        let l = w
            .list(&format!("S{epoch}"), epoch, "ab")
            .cert("E10bC1")
            .mk();
        assert_eq!(s.add_list(&as_list(&l)).unwrap(), ListAdded::New);
    }
    assert_eq!(
        s.unchecked_lists_len(),
        3,
        "three under one serial, the oldest dropped each time"
    );
    // In all: lists under another serial are held up to the total, the oldest of all going first.
    for epoch in 1..=3u64 {
        let l = w.list(&format!("X{epoch}"), epoch, "ab").cert("CX").mk();
        assert_eq!(s.add_list(&as_list(&l)).unwrap(), ListAdded::New);
    }
    assert_eq!(s.unchecked_lists_len(), 4);
    // Lists under a serial that is never issued cannot hold the room: a hundred of them, and the next list that comes is
    // still held.
    for epoch in 1..=100u64 {
        let l = w
            .list(&format!("J{epoch}"), 10 + epoch, "ab")
            .cert("CX")
            .mk();
        s.add_list(&as_list(&l)).unwrap();
    }
    assert_eq!(s.unchecked_lists_len(), 4);
    let fresh = w.list("F1", 1, "a").cert("E10bC1").mk();
    assert_eq!(s.add_list(&as_list(&fresh)).unwrap(), ListAdded::New);
    assert!(held(&s).contains(&wire(&fresh)));
    assert_eq!(s.unchecked_lists_len(), 4);
    // None of it is persisted, and the certificate checks what is held.
    assert!(s.persisted_facts().lists.is_empty());
    offer(&mut s, &c1);
    assert_eq!(
        s.floor(),
        Some(1),
        "the list that verifies under the certificate counts"
    );
}

/// Copies of `list` whose signatures are `n` distinct values that all sort below `list`'s.
fn smaller_copies(
    list: &crate::d1::writer_list::WriterList,
    n: u8,
) -> Vec<crate::d1::writer_list::WriterList> {
    (0..n)
        .map(|i| {
            let mut c = list.clone();
            c.signature = [0u8; 64];
            c.signature[63] = i;
            assert!(c.signature < list.signature);
            c
        })
        .collect()
}

#[test]
fn an_unchecked_list_that_is_refused_displaced_evicted_or_lost_is_recovered_by_offering_it_again() {
    let w = World::new();
    let [cert, genuine, ..] = list_and_copies(&w);
    let list = as_list(&genuine);
    let copies = smaller_copies(&list, crate::d1::head::MAX_UNCHECKED_PER_BODY as u8);
    let unchecked = |s: &CasMutableStore| s.unchecked_lists_len();
    let recovers = |mut s: CasMutableStore, what: &str| {
        // The certificate arrives: whatever is held is checked, and the copies fall away.
        offer(&mut s, &cert);
        assert_eq!(s.floor(), None, "{what}: the genuine list is not held");
        assert_eq!(unchecked(&s), 0);
        // Offering it again recovers it.
        assert_eq!(s.add_list(&list).unwrap(), ListAdded::New, "{what}");
        assert_eq!(s.floor(), Some(1), "{what}");
    };
    // Displaced: held first, then pushed out by copies that sort below it.
    let mut s = unbounded(&w);
    assert_eq!(s.add_list(&list).unwrap(), ListAdded::New);
    for c in &copies {
        assert_eq!(s.add_list(c).unwrap(), ListAdded::New);
    }
    assert_eq!(unchecked(&s), copies.len());
    assert!(!s
        .snapshot(&w.key_id)
        .steward_facts
        .contains(&[&b"L"[..], &list.to_bytes()].concat()));
    recovers(s, "displaced");
    // Refused: the copies came first.
    let mut s = unbounded(&w);
    for c in &copies {
        s.add_list(c).unwrap();
    }
    assert_eq!(s.add_list(&list).unwrap(), ListAdded::Full);
    recovers(s, "refused");
    // Evicted: the list is the oldest of its serial when the room under the serial is used up by later lists.
    let mut s = unbounded(&w);
    s.add_list(&list).unwrap();
    for epoch in 0..crate::d1::head::MAX_UNCHECKED_PER_SERIAL as u64 {
        let later = w
            .list(&format!("S{epoch}"), 2 + epoch, "ab")
            .cert("E10bC1")
            .mk();
        s.add_list(&as_list(&later)).unwrap();
    }
    assert_eq!(unchecked(&s), crate::d1::head::MAX_UNCHECKED_PER_SERIAL);
    assert!(!s
        .snapshot(&w.key_id)
        .steward_facts
        .contains(&[&b"L"[..], &list.to_bytes()].concat()));
    offer(&mut s, &cert);
    assert_eq!(s.floor(), None, "evicted: epoch 1 is not held");
    assert_eq!(s.add_list(&list).unwrap(), ListAdded::New);
    assert_eq!(
        s.floor(),
        Some(crate::d1::head::MAX_UNCHECKED_PER_SERIAL as u64 + 1)
    );
    // Lost in a restart: nothing unchecked is persisted.
    let mut s = unbounded(&w);
    s.add_list(&list).unwrap();
    let mut restarted = unbounded(&w);
    restarted.import_facts(s.persisted_facts());
    assert_eq!(unchecked(&restarted), 0);
    recovers(restarted, "restarted");
}

#[test]
fn an_unchecked_list_keeps_its_age_when_another_certificate_arrives() {
    let limits = Limits {
        max_unchecked: 3,
        ..super::support::SCALED
    };
    let w = World::with_limits(limits);
    let mut s = unbounded(&w);
    // Three lists under a certificate nobody holds, offered so that arrival order is neither byte order nor its reverse:
    // epoch 2 is the oldest.
    for epoch in [2u64, 3, 1] {
        let l = w.list(&format!("X{epoch}"), epoch, "a").cert("CX").mk();
        assert_eq!(s.add_list(&as_list(&l)).unwrap(), ListAdded::New);
    }
    // Another certificate arrives: they are looked at again, and are still pending, in the same order of age.
    offer(&mut s, &w.cert("E10bC1"));
    assert_eq!(s.unchecked_lists_len(), 3);
    // One more: the oldest, X2, goes.
    let l = w.list("X4", 4, "a").cert("CX").mk();
    s.add_list(&as_list(&l)).unwrap();
    let held: Vec<Vec<u8>> = s
        .snapshot(&w.key_id)
        .steward_facts
        .iter()
        .filter(|b| b[0] == b'L')
        .map(|b| b[1..].to_vec())
        .collect();
    let gone = w.list("X2", 2, "a").cert("CX").mk();
    assert!(!held.contains(&wire(&gone)), "the oldest was dropped");
    assert_eq!(held.len(), 3);
}

#[test]
fn a_list_under_a_certificate_that_is_not_held_is_never_refused_for_the_copies_in_any_delivery_order(
) {
    let w = World::new(); // the scaled limits keep four signatures per body
    let cert = w.cert("E10bC1");
    let genuine = w.list("W1", 1, "ab").cert("E10bC1").mk();
    let copies: Vec<F> = [0x00u8, 0x01, 0x7f, 0xff]
        .iter()
        .map(|b| {
            let mut sig = [*b; 64];
            if *b == 0x00 {
                sig[63] = 0;
            }
            w.list(&format!("copy{b:02x}"), 1, "ab")
                .cert("E10bC1")
                .with_sig(sig)
                .mk()
        })
        .collect();
    let gsig = as_list(&genuine).signature;
    assert!(
        gsig > [0x01; 64] && gsig < [0xff; 64],
        "the genuine signature sorts inside the copies"
    );
    let mut facts = vec![cert, genuine.clone()];
    facts.extend(copies);
    let all = orders(&facts);
    assert_eq!(all.len(), 720);
    let mut refused = 0;
    for order in &all {
        let mut s = unbounded(&w);
        for f in order {
            match &**f {
                Fact::List(l) => {
                    let added = s.add_list(&l.list);
                    if f.name() == "W1" && added == Ok(ListAdded::Full) {
                        refused += 1;
                    }
                }
                _ => offer(&mut s, f),
            }
        }
        let names: Vec<&str> = order.iter().map(|f| f.name()).collect();
        assert_eq!(s.floor(), Some(1), "{names:?}");
        let offered: Vec<Vec<u8>> = s
            .offered_facts()
            .lists
            .iter()
            .map(|l| l.to_bytes())
            .collect();
        assert_eq!(offered, vec![wire(&genuine)], "{names:?}");
        assert_eq!(s.unchecked_lists_len(), 0, "{names:?}");
    }
    assert_eq!(
        refused, 0,
        "the list that verifies was refused in {refused} of 720 orders"
    );
}

#[test]
fn only_copies_that_all_sort_below_a_list_can_keep_it_out_and_offering_it_again_with_its_certificate_works(
) {
    let w = World::new();
    let genuine = w.list("W1", 1, "ab").cert("E10bC1").mk();
    let mut s = unbounded(&w);
    for k in 1..=4u8 {
        let mut sig = [0u8; 64];
        sig[63] = k;
        let copy = w
            .list(&format!("below{k}"), 1, "ab")
            .cert("E10bC1")
            .with_sig(sig)
            .mk();
        assert_eq!(s.add_list(&as_list(&copy)).unwrap(), ListAdded::New);
    }
    // Four signatures below it are held, which is as many as a body keeps: it is not held, and is not an error.
    assert_eq!(s.add_list(&as_list(&genuine)).unwrap(), ListAdded::Full);
    // The certificate arrives: the copies are checked and dropped; the list is offered again and counts.
    offer(&mut s, &w.cert("E10bC1"));
    assert_eq!(s.unchecked_lists_len(), 0);
    assert_eq!(s.add_list(&as_list(&genuine)).unwrap(), ListAdded::New);
    assert_eq!(s.floor(), Some(1));
}

// ---- the unbounded and bounded buffer ----------------------------------------------------------------------------

#[test]
fn a_bounded_buffer_only_saves_offering_again_it_never_changes_what_is_stored() {
    let w = World::new();
    let w1 = w.list("W1", 1, "a").mk();
    let c1 = w.rec("c1", "a", 1, 1, &[]).mk();
    let c2 = w.rec("c2", "a", 1, 2, &[&c1]).mk();
    let c3 = w.rec("c3", "a", 1, 3, &[&c2]).mk();
    let c4 = w.rec("c4", "a", 1, 4, &[&c3]).mk();
    let chain = [c1.clone(), c2.clone(), c3.clone(), c4.clone()];
    let mut s = w.store(2);
    offer(&mut s, &w1);
    for f in chain.iter().rev() {
        offer(&mut s, f);
    }
    // c4 and c3 fit in the buffer; c2 pushed the oldest (c4) out; c1 is stored, and c2 and c3 follow it.
    assert_eq!(s.stored(&w.key_id).count(), 3);
    assert_eq!(s.waiting_len(), 0);
    assert!(
        s.record(&w.key_id, &c4.rec().hash).is_none(),
        "c4 was dropped"
    );
    offer(&mut s, &c4);
    assert_eq!(
        s.stored(&w.key_id).count(),
        4,
        "offered again, c4 is stored"
    );
    assert_eq!(s.waiting_len(), 0);
    assert_eq!(s.head(&w.key_id).unwrap().record_hash, c4.rec().hash);

    // With no buffer at all, re-offering finishes the job and the result is the same.
    let mut z = w.store(0);
    offer(&mut z, &w1);
    for f in chain.iter().rev() {
        offer(&mut z, f);
    }
    assert_eq!((z.stored(&w.key_id).count(), z.waiting_len()), (1, 0));
    anti_entropy(&mut z, &w, &chain);
    assert_eq!(z.snapshot(&w.key_id).stored, s.snapshot(&w.key_id).stored);
}

// ---- the waiting buffer is bounded for the whole store, and a new fact looks only at what it can unblock ----------------

/// `n` records by throwaway writers that no list names, spread over `keys` keys: each waits for a list that never comes.
fn junk(w: &World, n: usize, keys: usize) -> Vec<F> {
    (0..n)
        .map(|i| {
            let mut key = w.key_id;
            key[0] = (i % keys) as u8;
            key[1] = 0xee;
            w.rec(&format!("junk{i}"), &format!("thrown-away-{i}"), 1, 1, &[])
                .on_key(key)
                .mk()
        })
        .collect()
}

#[test]
fn the_waiting_buffer_is_bounded_for_the_whole_store_and_a_waiting_record_takes_no_per_key_state() {
    let w = World::new();
    // 200 junk records over 40 keys, a store-wide room of 10: ten are kept, however the keys are spread.
    let records = junk(&w, 200, 40);
    let mut s = w.store(10);
    for f in &records {
        offer(&mut s, f);
    }
    assert_eq!(s.waiting_len(), 10);
    // Not one of them made a key: only a record that is stored (or unadmitted) does.
    assert_eq!(s.key_ids().count(), 0);
    assert_eq!(s.snapshot(&w.key_id), w.store(10).snapshot(&w.key_id));
    // With no room at all, nothing is kept and nothing is made.
    let mut none = w.store(0);
    for f in &records {
        offer(&mut none, f);
    }
    assert_eq!((none.waiting_len(), none.key_ids().count()), (0, 0));
    // The same rooms, whatever the order, ask for the same of what they hold: ten is ten.
    let mut reversed = w.store(10);
    for f in records.iter().rev() {
        offer(&mut reversed, f);
    }
    assert_eq!(reversed.waiting_len(), 10);
    // A record that is stored does make its key, and a record that leaves the buffer frees its room.
    let w1 = w.list("W1", 1, "a").mk();
    let a1 = w.rec("a1", "a", 1, 1, &[]).mk();
    offer(&mut s, &w1);
    offer(&mut s, &a1);
    assert_eq!(s.key_ids().count(), 1);
    assert_eq!(s.waiting_len(), 10, "none of the junk was unblocked");
}

#[test]
fn a_new_fact_looks_at_the_waiting_records_it_can_unblock_and_no_others() {
    let w = World::new();
    let mut s = w.store(usize::MAX);
    // 2,000 records wait for a list that names their writer. They are the only thing in the buffer for now.
    let records = junk(&w, 2_000, 16);
    for f in &records {
        offer(&mut s, f);
    }
    assert_eq!(s.waiting_len(), 2_000);
    assert_eq!(s.examined(), 0, "waiting is not looking again");

    // A list that names someone else, and then an honest writer's chain of 30 records, each stored on arrival: none of that
    // can unblock the junk, so none of it is looked at again, however many records wait.
    let list = w.list("W1", 1, "a").mk();
    let mut prev: Vec<F> = Vec::new();
    let mut chain: Vec<F> = Vec::new();
    for i in 1..=30u64 {
        let parents: Vec<&F> = prev.iter().collect();
        let r = w.rec(&format!("a{i}"), "a", 1, i, &parents).mk();
        prev = vec![r.clone()];
        chain.push(r);
    }
    let before = s.examined();
    offer(&mut s, &list);
    for r in &chain {
        offer(&mut s, r);
    }
    assert_eq!(s.stored(&w.key_id).count(), 30);
    assert_eq!(
        s.examined() - before,
        0,
        "31 facts arrived; the 2,000 that wait for other facts were not looked at"
    );
    assert_eq!(s.waiting_len(), 2_000);

    // A list that names one of the junk writers brings that writer's one record to its own check, and no more.
    let list2 = w.list_of("W1c", 1, &["a", "thrown-away-7"]).mk();
    let before = s.examined();
    offer(&mut s, &list2);
    assert_eq!(s.examined() - before, 1);
    // That record came with its block, so it is stored; the other 1,999 still wait.
    assert_eq!(s.waiting_len(), 1_999);
    assert_eq!(s.key_ids().count(), 2);
    // A list for another epoch: nobody waits for it.
    let before = s.examined();
    offer(&mut s, &w.list("W2", 2, "a").mk());
    assert_eq!(s.examined() - before, 0);
}

#[test]
fn a_block_or_a_parent_looks_only_at_the_records_that_name_it() {
    let w = World::new();
    let mut s = w.store(usize::MAX);
    offer(&mut s, &w.list("W1", 1, "a").mk());
    // 300 records of one listed writer, each waiting for its own block (no block is a fact of this store).
    let mut missing: Vec<F> = Vec::new();
    for i in 0..300u64 {
        let (addr, _) = w.good_block(&format!("never-{i}"), &w.tag, 1);
        // Distinct keys keep the writer's wseq chain out of it.
        let mut key = w.key_id;
        key[0] = (i % 250) as u8;
        key[1] = (i / 250) as u8;
        missing.push(
            w.rec(&format!("m{i}"), "a", 1, 1, &[])
                .detached(addr)
                .on_key(key)
                .mk(),
        );
    }
    for f in &missing {
        offer(&mut s, f);
    }
    assert_eq!(s.waiting_len(), 300);
    let before = s.examined();
    // One block arrives: only the one record that names it is looked at, and it is stored.
    let (addr, bytes) = w.good_block("never-17", &w.tag, 1);
    assert_eq!(
        s.add_block_bytes(&addr, &bytes),
        crate::d1::head::BlockAdded::Held
    );
    assert_eq!(s.examined() - before, 1);
    assert_eq!(s.waiting_len(), 299);

    // 200 children wait for one parent (their blocks came with them). A record elsewhere arrives: nobody looks. The parent
    // arrives: the 200 are looked at, once each.
    let parent = w.rec("p", "a", 1, 1, &[]).mk();
    let kids: Vec<F> = (0..200u64)
        .map(|i| w.rec(&format!("k{i}"), "a", 1, 2, &[&parent]).mk())
        .collect();
    for k in &kids {
        offer(&mut s, k);
    }
    assert_eq!(s.waiting_len(), 299 + 200);
    let before = s.examined();
    offer(
        &mut s,
        &w.rec("elsewhere", "a", 1, 1, &[]).on_key([9; 16]).mk(),
    );
    assert_eq!(s.examined() - before, 0);
    let before = s.examined();
    offer(&mut s, &parent);
    assert_eq!(s.examined() - before, 200);
    assert_eq!(s.stored(&w.key_id).count(), 201);
    assert_eq!(s.waiting_len(), 299);
    // The 200 that were stored left nothing in the index: one entry for each of the 299 that still wait for a block.
    assert_eq!(s.waiting_index_len(), 299);
}

#[test]
fn a_record_that_waits_with_a_block_unblocks_the_other_records_that_wait_for_that_block() {
    let w = World::new();
    let mut s = w.store(usize::MAX);
    offer(&mut s, &w.list("W1", 1, "a").mk());
    let (addr, bytes) = w.good_block("shared", &w.tag, 1);
    // `second` waits for the block. `first` waits for a parent but brings the block: the block is held, `second` is stored.
    let second = w.rec("second", "a", 1, 1, &[]).detached(addr).mk();
    let parent = w.rec("p", "a", 1, 1, &[]).on_key([4; 16]).mk();
    let first = w
        .rec("first", "a", 1, 2, &[&parent])
        .on_key([4; 16])
        .detached(addr)
        .mk();
    offer(&mut s, &second);
    assert_eq!(s.waiting_len(), 1);
    assert!(matches!(
        s.apply_with_block(first.rec().update.clone(), &bytes),
        ApplyOutcome::Waiting(_)
    ));
    assert_eq!(s.stored(&w.key_id).count(), 1, "`second` was stored");
    assert_eq!(s.waiting_len(), 1, "`first` still waits for its parent");
}

#[test]
fn a_set_of_facts_that_makes_a_waiting_record_invalid_takes_it_and_its_block_away() {
    let w = World::new();
    let mut s = w.store(usize::MAX);
    offer(&mut s, &w.list("W1", 1, "a").mk());
    let parent = w.rec("p", "a", 1, 1, &[]).mk();
    let child = w.rec("c", "a", 1, 2, &[&parent]).rev(9).mk();
    let (_, bytes, _, _) = child.rec().companion.clone().unwrap();
    let address = child.rec().update.target_block_hash;
    assert!(matches!(
        s.apply_with_block(child.rec().update.clone(), &bytes),
        ApplyOutcome::Waiting(_)
    ));
    assert!(s.block_bytes(&address).is_some());
    let (paddr, pbytes, _, _) = parent.rec().companion.clone().unwrap();
    let facts = crate::d1::head::FactSet {
        records: vec![parent.rec().update.clone(), child.rec().update.clone()],
        blocks: vec![(paddr, pbytes)],
        ..Default::default()
    };
    let report = s.import(facts, false);
    assert_eq!((report.applied, report.invalid.len()), (1, 1));
    assert_eq!((s.waiting_len(), s.waiting_index_len()), (0, 0));
    assert_eq!(s.waiting_target_index_len(), 0);
    assert!(s.block_bytes(&address).is_none(), "its block went with it");
    assert!(s.block_bytes(&paddr).is_some());
}

/// A block of this partition at `epoch` that is about `n` bytes, and its address.
fn big_block(w: &World, label: &str, epoch: u64, n: usize) -> ([u8; 32], Vec<u8>) {
    use crate::d1::keys::KEpoch;
    let mut plain = vec![0u8; n];
    plain[..label.len()].copy_from_slice(label.as_bytes());
    let bytes =
        crate::d1::block::D1Block::seal(&w.tag, epoch, &KEpoch::from_bytes([7; 32]), &plain)
            .unwrap()
            .to_canonical_bytes();
    (*blake3::hash(&bytes).as_bytes(), bytes)
}

fn held_block_bytes(s: &CasMutableStore) -> usize {
    s.blocks().map(|(_, b)| b.len()).sum()
}

#[test]
fn the_waiting_buffer_is_bounded_in_bytes_and_drops_the_oldest_first() {
    let w = World::new();
    // 64 records by keys no list names, each with a block of about a megabyte: the store keeps what fits the byte bound
    // (a policy number) and the newest of them, and holds no more block bytes than the bound.
    let mut s = w.store(usize::MAX);
    let mut addresses = Vec::new();
    let mut each = 0;
    for i in 0..64u64 {
        let (addr, bytes) = big_block(&w, &format!("blk{i}"), 1, 1_000_000);
        each = bytes.len();
        let r = w
            .rec(&format!("big{i}"), &format!("unlisted{i}"), 1, 1, &[])
            .detached(addr)
            .mk();
        addresses.push(addr);
        assert!(matches!(
            s.apply_with_block(r.rec().update.clone(), &bytes),
            ApplyOutcome::Waiting(_)
        ));
        assert!(held_block_bytes(&s) <= crate::d1::head::DEFAULT_WAITING_BYTES);
        assert!(s.waiting_cost_total() <= crate::d1::head::DEFAULT_WAITING_BYTES);
    }
    // About as many as fit the default bound.
    let fit = crate::d1::head::DEFAULT_WAITING_BYTES / each;
    assert!(
        (fit - 1..=fit).contains(&s.waiting_len()),
        "{} of {fit}",
        s.waiting_len()
    );
    assert_eq!(s.blocks().count(), s.waiting_len());
    assert_eq!(s.key_ids().count(), 0);
    // The oldest went, the newest stayed.
    assert!(s.block_bytes(&addresses[0]).is_none());
    assert!(s.block_bytes(&addresses[63]).is_some());
    // A smaller bound keeps fewer; a record that alone costs more than the bound is not kept, and neither is its block.
    let mut tight = w.store(usize::MAX).with_waiting_bytes(1_500_000);
    let mut kept_last = None;
    for i in 0..4u64 {
        let (addr, bytes) = big_block(&w, &format!("t{i}"), 1, 1_000_000);
        let r = w
            .rec(&format!("t{i}"), &format!("unlisted{i}"), 1, 1, &[])
            .detached(addr)
            .mk();
        tight.apply_with_block(r.rec().update.clone(), &bytes);
        kept_last = Some(addr);
    }
    assert_eq!(tight.waiting_len(), 1);
    assert_eq!(tight.blocks().count(), 1);
    assert!(
        tight.block_bytes(&kept_last.unwrap()).is_some(),
        "the newest is the one kept"
    );
    let mut tiny = w.store(usize::MAX).with_waiting_bytes(10_000);
    let older = w.rec("older", "unlisted-older", 1, 1, &[]).mk();
    offer(&mut tiny, &older);
    let (addr, bytes) = big_block(&w, "huge", 1, 100_000);
    let r = w.rec("huge", "unlisted", 1, 1, &[]).detached(addr).mk();
    tiny.apply_with_block(r.rec().update.clone(), &bytes);
    // A record that alone costs more than the bound is not kept, with its block, and does not push out the others.
    assert_eq!(
        (tiny.waiting_len(), tiny.blocks().count()),
        (1, 1),
        "the older record and its own block remain"
    );
    let mut none = w.store(0);
    offer(&mut none, &older);
    assert_eq!((none.waiting_len(), none.waiting_cost_total()), (0, 0));
}

#[test]
fn a_waiting_record_keeps_its_place_in_the_order_of_arrival_when_what_it_waits_for_changes() {
    let w = World::new();
    let mut s = w.store(2);
    offer(&mut s, &w.list("W1", 1, "ab").mk());
    let (a1, b1) = big_block(&w, "one", 1, 10_000);
    let p1 = w.rec("p1", "a", 1, 1, &[]).mk();
    let r1 = w.rec("r1", "a", 1, 2, &[&p1]).detached(a1).mk();
    let p2 = w.rec("p2", "b", 1, 1, &[]).on_key([2; 16]).mk();
    let r2 = w.rec("r2", "b", 1, 2, &[&p2]).on_key([2; 16]).mk();
    let p3 = w.rec("p3", "a", 1, 1, &[]).on_key([3; 16]).mk();
    let r3 = w.rec("r3", "a", 1, 2, &[&p3]).on_key([3; 16]).mk();
    // `r1` arrives first (it waits for its block), then `r2` (it waits for its parent). `r1`'s block arrives: it waits for
    // its parent now, and is still the oldest.
    offer(&mut s, &r1);
    offer(&mut s, &r2);
    assert_eq!(
        s.add_block_bytes(&a1, &b1),
        crate::d1::head::BlockAdded::Held
    );
    assert_eq!(s.waiting_len(), 2);
    // A third arrival makes room by dropping the oldest, `r1`: its parent no longer brings it.
    offer(&mut s, &r3);
    assert_eq!(s.waiting_len(), 2);
    offer(&mut s, &p1);
    offer(&mut s, &p2);
    assert_eq!(s.stored(&w.key_id).count(), 1, "r1 was dropped");
    assert_eq!(s.stored(&[2; 16]).count(), 2, "r2 was kept");
}

#[test]
fn the_bounds_are_inclusive_a_record_that_fits_exactly_is_kept_and_one_byte_less_room_is_not() {
    let w = World::new();
    let (a, _) = w.good_block("never", &w.tag, 1);
    let r1 = w.rec("r1", "a", 1, 1, &[]).detached(a).mk();
    let r2 = w.rec("r2", "b", 1, 1, &[]).on_key([2; 16]).detached(a).mk();
    let r3 = w.rec("r3", "c", 1, 1, &[]).on_key([3; 16]).detached(a).mk();
    let len = r1.rec().update.to_bytes().len();
    assert_eq!(len, r2.rec().update.to_bytes().len());
    // Room for exactly two records: both are kept, a third pushes out the oldest, and with no block anywhere nothing else
    // is involved.
    let mut s = w.store(usize::MAX).with_waiting_bytes(2 * len);
    for f in [&r1, &r2] {
        offer(&mut s, f);
    }
    assert_eq!((s.waiting_len(), s.waiting_cost_total()), (2, 2 * len));
    offer(&mut s, &r3);
    assert_eq!((s.waiting_len(), s.waiting_cost_total()), (2, 2 * len));
    // One byte less than a record: it is not kept at all. Exactly a record: it is.
    let mut short = w.store(usize::MAX).with_waiting_bytes(len - 1);
    offer(&mut short, &r1);
    assert_eq!(short.waiting_len(), 0);
    let mut exact = w.store(usize::MAX).with_waiting_bytes(len);
    offer(&mut exact, &r1);
    assert_eq!(exact.waiting_len(), 1);
    // The count bound pushes out the oldest the same way when there is no block to bring along.
    let mut two = w.store(2);
    for f in [&r1, &r2, &r3] {
        offer(&mut two, f);
    }
    assert_eq!(two.waiting_len(), 2);
}

#[test]
fn an_honest_record_that_arrives_before_its_parent_is_not_crowded_out_by_older_waiting_records() {
    let w = World::new();
    // The buffer holds four records, and four that no list names fill it.
    let mut s = w.store(4);
    for f in junk(&w, 4, 4) {
        offer(&mut s, &f);
    }
    assert_eq!(s.waiting_len(), 4);
    offer(&mut s, &w.list("W1", 1, "a").mk());
    let parent = w.rec("p", "a", 1, 1, &[]).mk();
    let child = w.rec("c", "a", 1, 2, &[&parent]).mk();
    // The child arrives first and waits for its parent; it pushes out the oldest of the others.
    offer(&mut s, &child);
    assert_eq!(s.waiting_len(), 4);
    offer(&mut s, &parent);
    assert_eq!(
        s.stored(&w.key_id).count(),
        2,
        "the child was kept and follows its parent"
    );
    assert_eq!(s.waiting_len(), 3);
}

#[test]
fn a_block_that_arrives_for_a_waiting_record_counts_against_the_byte_bound() {
    let w = World::new();
    let mut s = w.store(usize::MAX).with_waiting_bytes(1_500_000);
    offer(&mut s, &w.list("W1", 1, "ab").mk());
    let (a1, b1) = big_block(&w, "one", 1, 1_000_000);
    let (a2, b2) = big_block(&w, "two", 1, 1_000_000);
    // Two records wait for a block each, and then for a parent each (neither parent is here).
    let p1 = w.rec("p1", "a", 1, 1, &[]).mk();
    let p2 = w.rec("p2", "b", 1, 1, &[]).on_key([2; 16]).mk();
    let r1 = w.rec("r1", "a", 1, 2, &[&p1]).detached(a1).mk();
    let r2 = w
        .rec("r2", "b", 1, 2, &[&p2])
        .on_key([2; 16])
        .detached(a2)
        .mk();
    offer(&mut s, &r1);
    offer(&mut s, &r2);
    assert_eq!(s.waiting_len(), 2);
    assert!(s.waiting_cost_total() < 2_000, "no block is held yet");
    // The first block arrives: its record now holds it and waits for its parent; it costs about a megabyte.
    assert_eq!(
        s.add_block_bytes(&a1, &b1),
        crate::d1::head::BlockAdded::Held
    );
    assert_eq!(s.waiting_len(), 2);
    assert!(s.waiting_cost_total() > 1_000_000);
    // The second would take the buffer past its bound: the oldest record goes, with the block held for it.
    assert_eq!(
        s.add_block_bytes(&a2, &b2),
        crate::d1::head::BlockAdded::Held
    );
    assert_eq!(s.waiting_len(), 1);
    assert!(s.waiting_cost_total() <= 1_500_000);
    assert!(s.block_bytes(&a1).is_none());
    assert!(s.block_bytes(&a2).is_some());
    // A block exactly as big as the bound is held (it is inclusive); a byte more is not.
    let mut exact = w.store(usize::MAX).with_waiting_bytes(b1.len());
    offer(&mut exact, &w.list("W1", 1, "a").mk());
    offer(&mut exact, &r1);
    assert_eq!(
        exact.add_block_bytes(&a1, &b1),
        crate::d1::head::BlockAdded::Held
    );
    let mut one_short = w.store(usize::MAX).with_waiting_bytes(b1.len() - 1);
    offer(&mut one_short, &w.list("W1", 1, "a").mk());
    offer(&mut one_short, &r1);
    assert_eq!(
        one_short.add_block_bytes(&a1, &b1),
        crate::d1::head::BlockAdded::Discarded
    );
    // A block bigger than the bound is not held for a waiting record at all.
    let mut small = w.store(usize::MAX).with_waiting_bytes(100_000);
    offer(&mut small, &w.list("W1", 1, "a").mk());
    offer(&mut small, &r1);
    assert_eq!(
        small.add_block_bytes(&a1, &b1),
        crate::d1::head::BlockAdded::Discarded
    );
    assert_eq!(small.waiting_len(), 1);
}

/// `n` records by keys no list names, each offered without its block, and the address of the block each names.
fn waiting_without_blocks(
    w: &World,
    s: &mut CasMutableStore,
    n: u64,
    plain_len: usize,
) -> Vec<([u8; 32], Vec<u8>)> {
    let mut blocks = Vec::new();
    for i in 0..n {
        let (addr, bytes) = big_block(w, &format!("blk{i}"), 1, plain_len);
        let r = w
            .rec(&format!("rec{i}"), &format!("unlisted{i}"), 1, 1, &[])
            .detached(addr)
            .mk();
        assert!(matches!(
            s.apply(r.rec().update.clone()),
            ApplyOutcome::Waiting(_)
        ));
        blocks.push((addr, bytes));
    }
    blocks
}

#[test]
fn a_block_that_arrives_alone_for_a_record_waiting_for_a_writer_is_charged_to_it() {
    let w = World::new();
    let mut s = w.store(usize::MAX);
    let blocks = waiting_without_blocks(&w, &mut s, 64, 4_300_000);
    assert_eq!(s.waiting_len(), 64);
    assert!(s.waiting_cost_total() < 64 * 2_000, "no block is held yet");
    for (addr, bytes) in &blocks {
        s.add_block_bytes(addr, bytes);
        assert!(held_block_bytes(&s) <= crate::d1::head::DEFAULT_WAITING_BYTES);
        assert!(s.waiting_cost_total() <= crate::d1::head::DEFAULT_WAITING_BYTES);
        // Every block held is held for a record that waits.
        assert!(s.blocks().count() <= s.waiting_len());
    }
    assert!(
        held_block_bytes(&s) > 0,
        "the newest block that fits is held"
    );
    assert!(s.waiting_len() < 64);
}

#[test]
fn blocks_that_arrive_in_a_sync_for_waiting_records_are_charged_and_bounded() {
    let w = World::new();
    let mut s = w.store(usize::MAX);
    let blocks = waiting_without_blocks(&w, &mut s, 64, 1_000_000);
    let facts = crate::d1::head::FactSet {
        blocks,
        ..Default::default()
    };
    s.import(facts, false);
    assert!(held_block_bytes(&s) <= crate::d1::head::DEFAULT_WAITING_BYTES);
    assert!(s.waiting_cost_total() <= crate::d1::head::DEFAULT_WAITING_BYTES);
    assert!(s.blocks().count() <= s.waiting_len());
    assert!(held_block_bytes(&s) > 0);
    // A block bigger than the bound is not held for a waiting record by a sync either, and the record keeps waiting.
    let mut tight = w.store(usize::MAX).with_waiting_bytes(1_500_000);
    let blocks = waiting_without_blocks(&w, &mut tight, 1, 2_000_000);
    tight.import(
        crate::d1::head::FactSet {
            blocks: blocks.clone(),
            ..Default::default()
        },
        false,
    );
    assert!(tight.block_bytes(&blocks[0].0).is_none());
    assert_eq!(tight.waiting_len(), 1);
    // The bound is inclusive, as for a block that arrives alone: a block exactly as big as the bound is held, and then the
    // record that names it, which with its own bytes costs more than the bound, goes with it.
    let (addr, bytes) = big_block(&w, "exact", 1, 1_000_000);
    let mut exact = w.store(usize::MAX).with_waiting_bytes(bytes.len());
    let r = w
        .rec("exact", "unlisted-exact", 1, 1, &[])
        .detached(addr)
        .mk();
    exact.apply(r.rec().update.clone());
    exact.import(
        crate::d1::head::FactSet {
            blocks: vec![(addr, bytes.clone())],
            ..Default::default()
        },
        false,
    );
    assert_eq!((exact.waiting_len(), exact.blocks().count()), (0, 0));
    // One byte more than the bound is not held at all, and the record keeps waiting.
    let mut over = w.store(usize::MAX).with_waiting_bytes(bytes.len() - 1);
    over.apply(r.rec().update.clone());
    over.import(
        crate::d1::head::FactSet {
            blocks: vec![(addr, bytes)],
            ..Default::default()
        },
        false,
    );
    assert_eq!((over.waiting_len(), over.blocks().count()), (1, 0));
}

#[test]
fn a_block_held_through_one_record_is_charged_to_every_waiting_record_that_names_it() {
    let w = World::new();
    let mut s = w.store(usize::MAX).with_waiting_bytes(1_500_000);
    let (addr, bytes) = big_block(&w, "shared", 1, 1_000_000);
    let first = w.rec("first", "unlisted-a", 1, 1, &[]).detached(addr).mk();
    let second = w.rec("second", "unlisted-b", 1, 1, &[]).detached(addr).mk();
    // The first waits without the block; the second brings it.
    assert!(matches!(
        s.apply(first.rec().update.clone()),
        ApplyOutcome::Waiting(_)
    ));
    assert!(matches!(
        s.apply_with_block(second.rec().update.clone(), &bytes),
        ApplyOutcome::Waiting(_)
    ));
    // Both name a block of about a megabyte: together they cost more than the bound, so the older one goes.
    assert_eq!(s.waiting_len(), 1);
    assert!(s.waiting_cost_total() <= 1_500_000);
    assert!(
        s.block_bytes(&addr).is_some(),
        "the newer record still has it"
    );
}

#[test]
fn a_block_of_the_largest_size_can_wait_with_its_record_under_the_default_bound() {
    use crate::d1::block::MAX_PLAINTEXT_LEN;
    let w = World::new();
    let (addr, bytes) = big_block(&w, "largest", 1, MAX_PLAINTEXT_LEN);
    assert!(bytes.len() <= crate::d1::head::DEFAULT_WAITING_BYTES - 1_000_000);
    let r = w.rec("largest", "unlisted", 1, 1, &[]).detached(addr).mk();
    // It waits for its writer's list, with the block that came with it.
    let mut together = w.store(usize::MAX);
    assert!(matches!(
        together.apply_with_block(r.rec().update.clone(), &bytes),
        ApplyOutcome::Waiting(_)
    ));
    assert_eq!(together.waiting_len(), 1);
    assert!(together.block_bytes(&addr).is_some());
    // And it waits when the block comes after the record.
    let mut apart = w.store(usize::MAX);
    apart.apply(r.rec().update.clone());
    assert_eq!(
        apart.add_block_bytes(&addr, &bytes),
        crate::d1::head::BlockAdded::Held
    );
    assert_eq!(apart.waiting_len(), 1);
    assert!(apart.block_bytes(&addr).is_some());
    assert!(apart.waiting_cost_total() <= crate::d1::head::DEFAULT_WAITING_BYTES);
}

#[test]
fn a_waiting_record_offered_again_is_still_one_record_and_leaves_no_trace_when_it_goes() {
    let w = World::new();
    let mut s = w.store(usize::MAX);
    offer(&mut s, &w.list("W1", 1, "a").mk());
    let parent = w.rec("p", "a", 1, 1, &[]).mk();
    // A child with the wrong `rev`: it waits for its parent and is invalid when the parent is stored.
    let child = w.rec("c", "a", 1, 2, &[&parent]).rev(9).mk();
    let (_, bytes, _, _) = child.rec().companion.clone().unwrap();
    let address = child.rec().update.target_block_hash;
    assert!(matches!(
        s.apply_with_block(child.rec().update.clone(), &bytes),
        ApplyOutcome::Waiting(_)
    ));
    for _ in 0..3 {
        assert!(matches!(
            s.apply(child.rec().update.clone()),
            ApplyOutcome::Waiting(_)
        ));
        assert!(matches!(
            s.apply_with_block(child.rec().update.clone(), &bytes),
            ApplyOutcome::Waiting(_)
        ));
    }
    assert_eq!((s.waiting_len(), s.waiting_index_len()), (1, 1));
    assert_eq!(s.waiting_target_index_len(), 1);
    assert!(s.block_bytes(&address).is_some());
    offer(&mut s, &parent);
    // Invalid now: gone from the buffer, from the index, and its block with it.
    assert_eq!((s.waiting_len(), s.waiting_index_len()), (0, 0));
    assert_eq!(s.waiting_target_index_len(), 0);
    assert!(s.block_bytes(&address).is_none());
    assert_eq!(s.stored(&w.key_id).count(), 1);

    // A record that waits and is then stored leaves nothing behind either.
    let a2 = w.rec("a2", "a", 1, 2, &[&parent]).mk();
    let a3 = w.rec("a3", "a", 1, 3, &[&a2]).mk();
    offer(&mut s, &a3);
    assert_eq!((s.waiting_len(), s.waiting_index_len()), (1, 1));
    assert_eq!(s.waiting_target_index_len(), 1);
    offer(&mut s, &a2);
    assert_eq!((s.waiting_len(), s.waiting_index_len()), (0, 0));
    assert_eq!(s.waiting_target_index_len(), 0);
    assert_eq!(s.stored(&w.key_id).count(), 3);
}

#[test]
fn a_block_is_held_only_while_a_record_held_here_names_it_and_only_the_blocks_of_stored_records_are_offered(
) {
    let w = World::new();
    let steward_facts = [w.list("W1", 1, "ab").mk()];
    let mut s = w.store(usize::MAX);
    for f in &steward_facts {
        offer(&mut s, f);
    }
    // Blocks nobody names are not held: 50 of this partition's and 50 of another's.
    for i in 0..50 {
        let (a, b) = w.good_block(&format!("loose-{i}"), &w.tag, 1);
        assert_eq!(
            s.add_block_bytes(&a, &b),
            crate::d1::head::BlockAdded::Unreferenced
        );
        let (a, b) = w.good_block(&format!("foreign-{i}"), &w.other_tag, 1);
        assert_eq!(
            s.add_block_bytes(&a, &b),
            crate::d1::head::BlockAdded::Discarded
        );
    }
    assert_eq!(s.blocks().count(), 0);
    assert!(s.offered_facts().blocks.is_empty());
    assert!(s.persisted_facts().blocks.is_empty());
    let mut peer = w.store(usize::MAX);
    peer.sync_from(&s);
    assert_eq!(peer.blocks().count(), 0);

    // A record that waits for its parent brings its block; the block is held, since the record is, but it is not offered
    // while the record is not stored.
    let r1 = w.rec("r1", "a", 1, 1, &[]).mk();
    let r2 = w.rec("r2", "a", 1, 2, &[&r1]).mk();
    let (_, b2, _, _) = r2.rec().companion.clone().unwrap();
    let a2 = r2.rec().update.target_block_hash;
    assert!(matches!(
        s.apply_with_block(r2.rec().update.clone(), &b2),
        ApplyOutcome::Waiting(_)
    ));
    assert_eq!(s.block_bytes(&a2), Some(&b2[..]));
    assert!(s.offered_facts().blocks.is_empty());
    // The parent arrives (with its block): both are stored, and now both blocks are offered.
    offer(&mut s, &r1);
    assert_eq!(s.stored(&w.key_id).count(), 2);
    let offered = s.offered_facts().blocks;
    assert_eq!(offered.len(), 2);
    assert!(offered.iter().any(|(a, _)| *a == a2));
    peer.sync_from(&s);
    assert_eq!(peer.blocks().count(), 2);
    assert_eq!(peer.snapshot(&w.key_id), s.snapshot(&w.key_id));

    // A record that does not wait for the buffer (no room) takes its block with it: nothing is held.
    let mut tight = w.store(0);
    offer(&mut tight, &w.list("W1", 1, "ab").mk());
    assert!(matches!(
        tight.apply_with_block(r2.rec().update.clone(), &b2),
        ApplyOutcome::Waiting(_)
    ));
    assert_eq!(tight.blocks().count(), 0);

    // A record that is invalid takes its block with it too: a block of another partition is no block of this one.
    let mut u = w.store(usize::MAX);
    offer(&mut u, &w.list("W1", 1, "ab").mk());
    let wrong = w.rec("wrong", "a", 1, 1, &[]).block_tag_u().mk();
    let (_, wb, _, _) = wrong.rec().companion.clone().unwrap();
    assert_eq!(
        u.apply_with_block(wrong.rec().update.clone(), &wb),
        ApplyOutcome::Invalid(InvalidReason::BlockHeader)
    );
    assert_eq!(u.blocks().count(), 0);
    // A record that waits for a list is kept, but a block of another partition that came with it is not held: only this
    // partition's blocks are.
    let unlisted = w.rec("unlisted", "z", 1, 1, &[]).block_tag_u().mk();
    let (_, ub, _, _) = unlisted.rec().companion.clone().unwrap();
    assert!(matches!(
        u.apply_with_block(unlisted.rec().update.clone(), &ub),
        ApplyOutcome::Waiting(_)
    ));
    assert_eq!(u.waiting_len(), 1);
    assert_eq!(u.blocks().count(), 0);
}

#[test]
fn a_block_goes_with_the_last_record_that_names_it() {
    let w = World::new();
    let mut s = w.store(usize::MAX);
    offer(&mut s, &w.list("W1", 1, "ab").mk());
    // Two records of one key and one block: a waits for a parent that never comes; b is invalid once its parent arrives.
    let root = w.rec("root", "a", 1, 1, &[]).mk();
    let r_ok = w.rec("ok", "a", 1, 2, &[&root]).mk();
    let (_, bytes, _, _) = r_ok.rec().companion.clone().unwrap();
    let addr = r_ok.rec().update.target_block_hash;
    // A second record that names the same block, with the wrong `rev`: it will be invalid when its parent is stored.
    let r_bad = w.rec("bad", "a", 1, 2, &[&root]).rev(9).detached(addr).mk();
    for f in [&r_ok, &r_bad] {
        let rec = f.rec();
        assert!(matches!(
            s.apply_with_block(rec.update.clone(), &bytes),
            ApplyOutcome::Waiting(_)
        ));
    }
    assert_eq!(s.waiting_len(), 2);
    assert!(s.block_bytes(&addr).is_some());
    // The parent arrives: `ok` is stored, `bad` is invalid and leaves; the block stays, since `ok` is stored.
    offer(&mut s, &root);
    assert_eq!(s.waiting_len(), 0);
    assert_eq!(s.stored(&w.key_id).count(), 2);
    assert!(s.block_bytes(&addr).is_some());
    // A block that only an invalid record named does not stay.
    let mut t = w.store(usize::MAX);
    offer(&mut t, &w.list("W1", 1, "ab").mk());
    let lone = w.rec("lone", "a", 1, 2, &[&root]).rev(9).mk();
    let (_, lb, _, _) = lone.rec().companion.clone().unwrap();
    let laddr = lone.rec().update.target_block_hash;
    assert!(matches!(
        t.apply_with_block(lone.rec().update.clone(), &lb),
        ApplyOutcome::Waiting(_)
    ));
    assert!(t.block_bytes(&laddr).is_some());
    offer(&mut t, &root);
    assert_eq!(t.waiting_len(), 0);
    assert!(
        t.block_bytes(&laddr).is_none(),
        "the only record that named it is gone"
    );
}

#[test]
fn a_block_two_records_name_stays_while_either_is_held_however_the_first_arrived() {
    let w = World::new();
    let mut base = w.store(usize::MAX);
    offer(&mut base, &w.list("W1", 1, "a").mk());
    let s1 = w.rec("s1", "a", 1, 1, &[]).mk();
    let (_, bytes, _, _) = s1.rec().companion.clone().unwrap();
    let addr = s1.rec().update.target_block_hash;
    // A second record, on another key, names the same block and then turns out to be invalid (its `rev` is wrong).
    let parent = w.rec("p", "a", 1, 1, &[]).on_key([5; 16]).mk();
    let bad = w
        .rec("bad", "a", 1, 2, &[&parent])
        .on_key([5; 16])
        .rev(7)
        .detached(addr)
        .mk();
    for how in ["apply_with_block", "sync_from"] {
        let mut s = base.clone();
        if how == "apply_with_block" {
            assert_eq!(
                s.apply_with_block(s1.rec().update.clone(), &bytes),
                ApplyOutcome::Applied
            );
        } else {
            let mut peer = base.clone();
            peer.apply_with_block(s1.rec().update.clone(), &bytes);
            assert_eq!(s.sync_from(&peer).applied, 1);
        }
        assert!(s.block_bytes(&addr).is_some(), "{how}");
        // `bad` waits for `parent`, and names the block (which is already held).
        assert!(matches!(
            s.apply(bad.rec().update.clone()),
            ApplyOutcome::Waiting(_)
        ));
        offer(&mut s, &parent);
        assert_eq!(s.waiting_len(), 0, "{how}: `bad` was invalid and left");
        // It named the block, and so does the stored `s1`: the block stays.
        assert!(s.block_bytes(&addr).is_some(), "{how}");
        assert_eq!(s.offered_facts().blocks.len(), 2, "{how}");
    }
}

#[test]
fn a_set_of_facts_that_cannot_be_stored_makes_no_key_and_a_block_for_a_waiting_record_is_taken_from_it(
) {
    let w = World::new();
    let mut s = unbounded(&w);
    // 30 records by unlisted writers over 30 keys, offered as a peer's set: counted as waiting, not kept, no key made.
    let records = junk(&w, 30, 30);
    let facts = crate::d1::head::FactSet {
        records: records.iter().map(|f| f.rec().update.clone()).collect(),
        blocks: records
            .iter()
            .map(|f| {
                let (a, b, _, _) = f.rec().companion.clone().unwrap();
                (a, b)
            })
            .collect(),
        ..Default::default()
    };
    let report = s.import(facts, false);
    assert_eq!(
        (report.applied, report.waiting, report.invalid.len()),
        (0, 30, 0)
    );
    assert_eq!(
        (s.key_ids().count(), s.waiting_len(), s.blocks().count()),
        (0, 0, 0)
    );

    // A record that waits for its block here, and a set that carries the block and no record: the block is taken.
    offer(&mut s, &w.list("W1", 1, "a").mk());
    let (addr, bytes) = w.good_block("late", &w.tag, 1);
    let r = w.rec("r", "a", 1, 1, &[]).detached(addr).mk();
    offer(&mut s, &r);
    assert_eq!((s.waiting_len(), s.blocks().count()), (1, 0));
    let carried = crate::d1::head::FactSet {
        blocks: vec![(addr, bytes.clone())],
        ..Default::default()
    };
    s.import(carried, false);
    assert_eq!((s.waiting_len(), s.stored(&w.key_id).count()), (0, 1));
    assert_eq!(s.block_bytes(&addr), Some(&bytes[..]));
}

#[test]
fn a_record_that_arrives_with_a_block_unblocks_the_other_records_that_wait_for_that_block() {
    let w = World::new();
    let mut s = unbounded(&w);
    offer(&mut s, &w.list("W1", 1, "a").mk());
    let (addr, bytes) = w.good_block("shared", &w.tag, 1);
    let first = w.rec("first", "a", 1, 1, &[]).detached(addr).mk();
    let second = w
        .rec("second", "a", 1, 1, &[])
        .on_key([4; 16])
        .detached(addr)
        .mk();
    offer(&mut s, &first);
    offer(&mut s, &second);
    assert_eq!(s.waiting_len(), 2);
    // `first` arrives again, this time with the block: it is stored, and so is the one that waited for the same block.
    assert_eq!(
        s.apply_with_block(first.rec().update.clone(), &bytes),
        ApplyOutcome::Applied
    );
    assert_eq!(s.waiting_len(), 0);
    assert_eq!(s.key_ids().count(), 2);
}

// ---- one set of certificate facts for the replica --------------------------------------------------------------------

/// Two stores of one replica on one handle, and a third that is the same replica's but learns the facts. Store `a` holds the
/// list for epoch 1 signed under certificate `E10bC1` (not held), so it holds it unchecked; the certificate is then learned
/// through `other`, which shares the handle.
fn behind_store(w: &World, cap: usize) -> (CasMutableStore, CasMutableStore, F) {
    let handle = crate::d1::cert::SharedCertStore::new(w.certs());
    let mut a =
        CasMutableStore::with_limits(w.tag, handle.clone(), w.limits).with_waiting_capacity(cap);
    let mut other = CasMutableStore::with_limits(w.other_tag, handle.clone(), w.limits)
        .with_waiting_capacity(cap);
    let list = w.list("W1", 1, "ab").cert("E10bC1").mk();
    offer(&mut a, &list);
    assert_eq!((a.floor(), a.unchecked_lists_len()), (None, 1));
    let c1 = w.cert("E10bC1");
    offer(&mut other, &c1);
    assert!(a.needs_certificate_sync());
    assert!(!other.needs_certificate_sync());
    assert!(a.certificate_handle().ptr_eq(other.certificate_handle()));
    (a, other, c1)
}

/// The list inside a list fact.
fn as_list(f: &F) -> crate::d1::writer_list::WriterList {
    match &**f {
        Fact::List(l) => l.list.clone(),
        _ => panic!("{} is not a list", f.name()),
    }
}

#[test]
fn a_store_that_is_behind_takes_the_certificate_facts_in_before_anything_else_it_does() {
    let w = World::new();
    let key = w.key_id;
    let r1 = w.rec("r1", "a", 1, 1, &[]).mk();
    let (_, bytes, _, _) = r1.rec().companion.clone().unwrap();
    let address = r1.rec().update.target_block_hash;
    let steward = w.signer("E10bC1");

    // Reading: the answers are as of the last sync, and the floor is reported as not fresh.
    let (a, _, _) = behind_store(&w, usize::MAX);
    let fr = EpochFloor {
        tag: w.tag,
        epoch: 1,
        ledger_seq: 1,
        issued_at: 1_000,
    };
    assert!(!a.floor_is_fresh(&fr, 1_000, true));
    assert_eq!(a.read_status(&key, &fr, 1_000, true), ReadStatus::Stale);
    let mut synced = a.clone();
    synced
        .add_certificate(&w.signer("E10bC1").cert().clone())
        .unwrap();
    assert!(synced.floor_is_fresh(&fr, 1_000, true));
    assert_eq!(synced.read_status(&key, &fr, 1_000, true), ReadStatus::None);

    // add_list: a list added while behind finds the lists that were waiting for the certificate checked.
    let (mut a, _, _) = behind_store(&w, usize::MAX);
    a.add_list(&as_list(&w.list("W2", 2, "ab").cert("E10bC1").mk()))
        .unwrap();
    assert_eq!(
        a.floor(),
        Some(2),
        "epoch 1 was checked first, so epoch 2 counts"
    );
    assert_eq!(a.unchecked_lists_len(), 0);

    // apply: a record by a writer that only the list that waited for its certificate names is stored.
    let (mut a, _, _) = behind_store(&w, usize::MAX);
    assert_eq!(
        a.apply_with_block(r1.rec().update.clone(), &bytes),
        ApplyOutcome::Applied
    );

    // add_block_bytes: a record that waited for the list (before the certificate was learned elsewhere) now waits for its
    // block, and the block unblocks it.
    let handle = crate::d1::cert::SharedCertStore::new(w.certs());
    let mut a = CasMutableStore::with_limits(w.tag, handle.clone(), w.limits);
    let mut other = CasMutableStore::with_limits(w.other_tag, handle.clone(), w.limits);
    offer(&mut a, &w.list("W1", 1, "ab").cert("E10bC1").mk());
    let detached = w.rec("d1", "a", 1, 1, &[]).detached(address).mk();
    assert!(matches!(
        a.apply(detached.rec().update.clone()),
        ApplyOutcome::Waiting(_)
    ));
    offer(&mut other, &w.cert("E10bC1"));
    assert!(a.needs_certificate_sync());
    assert_eq!(
        a.add_block_bytes(&address, &bytes),
        crate::d1::head::BlockAdded::Held
    );
    assert_eq!(a.stored(&key).count(), 1);

    // A set of facts that carries no certificate is judged against the lists the replica now holds.
    let (mut a, _, _) = behind_store(&w, usize::MAX);
    let facts = crate::d1::head::FactSet {
        records: vec![r1.rec().update.clone()],
        blocks: vec![(address, bytes.clone())],
        ..Default::default()
    };
    assert_eq!(a.import(facts, false).applied, 1);

    // sync_from: a peer's records are admitted against the lists the replica now holds.
    let (mut a, _, _) = behind_store(&w, usize::MAX);
    let mut peer = w.store(usize::MAX);
    offer(&mut peer, &w.cert("E10bC1"));
    offer(&mut peer, &w.list("W1", 1, "ab").cert("E10bC1").mk());
    offer(&mut peer, &r1);
    assert_eq!(a.sync_from(&peer).applied, 1);

    // write: the writer is eligible once the replica's facts are taken in.
    let (mut a, _, _) = behind_store(&w, usize::MAX);
    let written = a.write(&w.wk("a"), key, &w.block(1, "v"));
    assert!(written.is_ok(), "{written:?}");

    // remove_writer and add_writer read the floor, which the facts that arrived elsewhere decide.
    let (mut a, _, _) = behind_store(&w, usize::MAX);
    let removal = a
        .remove_writer(
            steward,
            &EpochFloor {
                tag: w.tag,
                epoch: 1,
                ledger_seq: 1,
                issued_at: 1_000,
            },
            &[w.writer_pub("b")],
        )
        .unwrap();
    assert_eq!((removal.list.epoch, a.floor()), (2, Some(2)));
    let (mut a, _, _) = behind_store(&w, usize::MAX);
    assert!(a.add_writer(steward, &w.writer_pub("c")).is_ok());
    assert_eq!(a.writers_at(1).unwrap().len(), 3);

    // The certificate facts themselves: offering a certificate another holder learned first still brings this store up to
    // date, and so does a revocation.
    let (mut a, _, c1) = behind_store(&w, usize::MAX);
    let Fact::Cert(c1) = &*c1 else { unreachable!() };
    assert_eq!(
        a.add_certificate(&c1.cert).unwrap(),
        crate::d1::cert::CertAdded::AlreadyHeld
    );
    assert_eq!((a.floor(), a.needs_certificate_sync()), (Some(1), false));
    let (mut a, _, _) = behind_store(&w, usize::MAX);
    let Fact::Revoke(rv) = &*w.revoke("RvC1", "E10bC1") else {
        unreachable!()
    };
    assert!(a.apply_revocation(&rv.revocation).unwrap());
    assert_eq!((a.floor(), a.unchecked_lists_len()), (None, 0));
    assert_eq!(a.offered_facts().lists.len(), 1, "checked, and void");
}

#[test]
fn the_stores_of_one_replica_see_each_others_certificates_and_a_clone_is_a_replica_of_its_own() {
    let w = World::new();
    let (mut a, mut other, _) = behind_store(&w, usize::MAX);
    // A revocation learned by the other store is the replica's fact: `a` sees it and, once it takes it in, acts on it.
    let Fact::Revoke(rv) = &*w.revoke("RvC1", "E10bC1") else {
        unreachable!()
    };
    other.apply_revocation(&rv.revocation).unwrap();
    assert!(a.certificates().is_revoked(2));
    assert!(a.needs_certificate_sync());
    a.sync_certificates();
    assert!(!a.needs_certificate_sync());
    assert_eq!(a.floor(), None);
    // A clone has its own copy of the facts.
    let mut copy = other.clone();
    assert!(!copy.certificate_handle().ptr_eq(other.certificate_handle()));
    let Fact::Revoke(rv0) = &*w.revoke("RvC0", "C0") else {
        unreachable!()
    };
    copy.apply_revocation(&rv0.revocation).unwrap();
    assert!(copy.certificates().is_revoked(1));
    assert!(!other.certificates().is_revoked(1));
    assert!(!other.needs_certificate_sync());
}

// ---- the shared certificate facts under concurrent use -----------------------------------------------------------------

/// Run `work` on a thread and wait for it: a replica that deadlocks fails the test instead of hanging it.
fn finishes_within<T: Send + 'static>(
    seconds: u64,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(work());
    });
    rx.recv_timeout(std::time::Duration::from_secs(seconds))
        .ok()
}

#[test]
fn an_alert_hook_may_read_the_replicas_certificate_facts_and_every_hook_added_is_called() {
    let w = World::new();
    let handle = crate::d1::cert::SharedCertStore::new(w.certs());
    let mut a = CasMutableStore::with_limits(w.tag, handle.clone(), w.limits);
    // Two hooks, added through different holders; each reads the facts and the generation, and logs what it saw.
    type Seen = Vec<(&'static str, u64, bool)>;
    let log: std::sync::Arc<std::sync::Mutex<Seen>> = Default::default();
    for name in ["first", "second"] {
        let (h, sink) = (handle.clone(), log.clone());
        let hook = move |_: &crate::d1::cert::CertAlert| {
            let seen = h.snapshot();
            sink.lock()
                .unwrap()
                .push((name, h.generation(), seen.is_faulted(1)));
        };
        if name == "first" {
            a.certificate_handle().add_alert_hook(hook);
        } else {
            handle.add_alert_hook(hook);
        }
    }
    let clash = w.clash_with_c0();
    let outcome = finishes_within(10, move || a.add_certificate(&clash));
    assert_eq!(
        outcome.expect("a hook that reads the facts must not stall the replica"),
        Ok(crate::d1::cert::CertAdded::SerialFaulted)
    );
    let log = log.lock().unwrap().clone();
    assert_eq!(log.len(), 2, "{log:?}");
    assert_eq!((log[0].0, log[1].0), ("first", "second"));
    assert!(
        log.iter().all(|(_, _, faulted)| *faulted),
        "the hooks see the fault"
    );
}

#[test]
fn a_caller_that_keeps_the_certificate_facts_stalls_no_one() {
    let w = World::new();
    let handle = crate::d1::cert::SharedCertStore::new(w.certs());
    let store = CasMutableStore::with_limits(w.tag, handle.clone(), w.limits);
    let certs = w.many_certs(200);
    let writer_handle = handle.clone();
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop = done.clone();
    let writer = std::thread::spawn(move || {
        let mut n = 0usize;
        while !stop.load(std::sync::atomic::Ordering::SeqCst) {
            let _ = writer_handle.add_certificate(&certs[n % 200]);
            n += 1;
        }
    });
    let fr = EpochFloor {
        tag: w.tag,
        epoch: 1,
        ledger_seq: 1,
        issued_at: 1_000,
    };
    let finished = finishes_within(60, move || {
        for _ in 0..60 {
            // Hold the facts, and read the store while they are held.
            let held = store.certificates();
            let _ = store.needs_certificate_sync();
            let _ = store.floor_is_fresh(&fr, 1_000, true);
            let _ = store.offered_facts();
            assert!(held.certificates().count() >= 1);
        }
        true
    });
    done.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(finished, Some(true));
    writer.join().unwrap();
}

#[test]
fn a_replica_keeps_serving_facts_while_another_holder_learns_certificates() {
    let w = World::new();
    let handle = crate::d1::cert::SharedCertStore::new(w.certs());
    let mut reader = CasMutableStore::with_limits(w.tag, handle.clone(), w.limits);
    let certs = w.many_certs(3_000);
    for c in &certs {
        handle.add_certificate(c).unwrap();
    }
    reader.sync_certificates();
    let writer_handle = handle.clone();
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop = done.clone();
    // Another holder of the handle learns certificates (facts it already holds, and one that is new) without pause.
    let writer = std::thread::spawn(move || {
        let mut n = 0u64;
        while !stop.load(std::sync::atomic::Ordering::SeqCst) {
            let _ = writer_handle.add_certificate(&certs[(n % 3_000) as usize]);
            n += 1;
        }
        n
    });
    let finished = finishes_within(60, move || {
        let mut reads = 0;
        for _ in 0..100 {
            let facts = reader.offered_facts();
            assert!(facts.certificates.len() >= 3_000);
            let _ = reader.persisted_facts();
            reads += 1;
        }
        reads
    });
    done.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        finished,
        Some(100),
        "a reader and a writer on one handle must both make progress"
    );
    let writes = writer.join().unwrap();
    assert!(writes > 0);
}

// ---- replication ------------------------------------------------------------------------------------------------

#[test]
fn sync_is_idempotent_reports_what_it_did_and_never_offers_what_waits() {
    let w = World::new();
    let facts = scenario_facts(&w, "S4a");
    let mut peer = unbounded(&w);
    for f in &facts {
        offer(&mut peer, f);
    }
    // The peer's buffer holds records that wait (the ghost parent); they are not offered.
    assert!(peer.waiting_len() > 0);
    let mut me = unbounded(&w);
    let first = me.sync_from(&peer);
    assert_eq!(first.applied, 2);
    assert_eq!((first.waiting, first.invalid.len()), (0, 0));
    assert_eq!(me.snapshot(&w.key_id), peer.snapshot(&w.key_id));
    assert_eq!(
        me.waiting_len(),
        0,
        "the peer's waiting records are not ours"
    );
    let again = me.sync_from(&peer);
    assert_eq!(
        (again.applied, again.waiting, again.invalid.len()),
        (0, 0, 0)
    );
    assert_eq!(me.snapshot(&w.key_id), peer.snapshot(&w.key_id));
}

#[test]
fn a_peer_that_lacks_a_block_or_a_list_can_still_be_synced_later_and_invalid_records_are_reported()
{
    let w = World::new();
    let w1 = w.list("W1", 1, "ab").mk();
    let r1 = w.rec("r1", "a", 1, 1, &[]).mk();
    let r2 = w.rec("r2", "a", 1, 2, &[&r1]).mk();
    let bad = w.rec("bad", "b", 1, 1, &[&r1]).rev(9).mk();
    let mut full = unbounded(&w);
    for f in [&w1, &r1, &r2] {
        offer(&mut full, f);
    }
    // A partial replica holds the signed r2 but not its block (it stores nothing it cannot back).
    let mut partial = unbounded(&w);
    let mut facts = full.offered_facts();
    facts
        .blocks
        .retain(|(a, _)| *a != r2.rec().update.target_block_hash);
    partial.import_facts(facts);
    assert_eq!(
        partial.stored(&w.key_id).count(),
        1,
        "r2 waits for its block"
    );
    let mut me = unbounded(&w);
    let rep = me.sync_from(&partial);
    assert_eq!((rep.applied, rep.waiting), (1, 0));
    // A complete sync afterwards brings it, and the earlier refusal did not mark it as known.
    let rep = me.sync_from(&full);
    assert_eq!(rep.applied, 1);
    assert_eq!(me.head(&w.key_id).unwrap().record_hash, r2.rec().hash);
    // An invalid record in an offered set is reported, not stored.
    let mut facts = full.offered_facts();
    let b = bad.rec();
    let (addr, bytes, _, _) = b.companion.clone().unwrap();
    facts.blocks.push((addr, bytes));
    facts.records.push(b.update.clone());
    let mut fresh = unbounded(&w);
    let rep = fresh.import_facts(facts);
    assert_eq!(rep.invalid, vec![(b.hash, InvalidReason::Rev)]);
    assert_eq!(fresh.stored(&w.key_id).count(), 2);
}

// ---- loading persisted facts: the bounds -------------------------------------------------------------------------

#[test]
fn loading_persisted_facts_checks_each_bound_at_its_edge_and_loads_nothing_over_one() {
    let w = World::new();
    let facts = scenario_facts(&w, "E10b");
    let [c1, rv, w1o, w2x, r1, b2] = facts_named(
        &facts,
        &["E10bC1", "E10bRv", "E10bW1o", "E10bW2x", "E10br1", "E10bb2"],
    )[..] else {
        unreachable!()
    };
    let mut s = unbounded(&w);
    for f in [c1, w1o, w2x, r1, b2, rv] {
        offer(&mut s, f);
    }
    let all = s.persisted_facts();
    let bytes: usize = all.blocks.iter().map(|(_, b)| b.len()).sum();
    let (records, certs, revocations, lists) = (
        all.records.len(),
        all.certificates.len(),
        all.revocations.len(),
        all.lists.len(),
    );
    assert!(
        records > 0 && bytes > 0 && certs > 0 && revocations > 0 && lists > 0,
        "{records} {bytes} {certs} {revocations} {lists}"
    );
    let load = |facts: FactSet, r: usize, b: usize, st: usize| {
        let mut store = unbounded(&w);
        let out = store.load_persisted_facts_within(facts, r, b, st);
        (out, store)
    };
    let big = usize::MAX;
    // At the edge the set is taken, and it gives the replica that persisted it.
    let (out, store) = load(
        all.clone(),
        records,
        bytes,
        certs.max(revocations).max(lists),
    );
    assert!(out.is_ok());
    assert_eq!(store.snapshot(&w.key_id), s.snapshot(&w.key_id));
    // One under each bound, alone, is refused and nothing is loaded.
    let refused = |facts: FactSet, r: usize, b: usize, st: usize| {
        let (out, store) = load(facts, r, b, st);
        assert!(matches!(out, Err(D1Error::TooLarge(_))), "{out:?}");
        assert!(store.persisted_facts() == unbounded(&w).persisted_facts());
    };
    refused(all.clone(), records - 1, big, big);
    refused(all.clone(), big, bytes - 1, big);
    let only = |keep: u8| FactSet {
        certificates: if keep == 0 {
            all.certificates.clone()
        } else {
            vec![]
        },
        revocations: if keep == 1 {
            all.revocations.clone()
        } else {
            vec![]
        },
        lists: if keep == 2 { all.lists.clone() } else { vec![] },
        ..FactSet::default()
    };
    refused(only(0), big, big, certs - 1);
    refused(only(1), big, big, revocations - 1);
    refused(only(2), big, big, lists - 1);
    assert!(load(only(0), big, big, certs).0.is_ok());
    assert!(load(only(1), big, big, revocations).0.is_ok());
    assert!(load(only(2), big, big, lists).0.is_ok());
}

// ---- certificate revocation: records leave and return -----------------------------------------------------------

#[test]
fn a_revoked_certificate_demotes_records_to_unadmitted_facts_that_return_with_the_reissued_lists() {
    let w = World::new();
    let facts = scenario_facts(&w, "E10b");
    let [c1, rv, w1o, w2x, w1n, r1, b2] = facts_named(
        &facts,
        &[
            "E10bC1", "E10bRv", "E10bW1o", "E10bW2x", "E10bW1n", "E10br1", "E10bb2",
        ],
    )[..] else {
        unreachable!()
    };
    let mut s = unbounded(&w);
    for f in [w1o, w2x, r1, b2] {
        offer(&mut s, f);
    }
    assert_eq!((s.floor(), s.stored(&w.key_id).count()), (Some(2), 2));
    // Revoke the certificate: the lists under it stop counting and the records lose their authorisation. The two stored
    // records are judged again.
    let before = s.examined();
    offer(&mut s, rv);
    assert_eq!(s.examined() - before, 2);
    assert_eq!(
        s.floor(),
        None,
        "no live list: nothing is stored, nothing is current"
    );
    assert_eq!(s.stored(&w.key_id).count(), 0);
    assert_eq!(s.unadmitted(&w.key_id).count(), 2, "kept, not dropped");
    assert_eq!(s.head(&w.key_id), None);
    assert_eq!(s.status(&w.key_id), HeadStatus::None);
    // Never offered, never counted.
    assert_eq!(s.offered_facts().records.len(), 0);
    let mut peer = unbounded(&w);
    assert_eq!(peer.sync_from(&s).applied, 0);
    // Persisted, though, so that a restart does not lose them; reloading rebuilds the same state.
    let persisted = s.persisted_facts();
    assert_eq!(persisted.records.len(), 2);
    let mut reloaded = unbounded(&w);
    reloaded.import_facts(persisted);
    assert_eq!(reloaded.snapshot(&w.key_id), s.snapshot(&w.key_id));
    assert_eq!(reloaded.unadmitted(&w.key_id).count(), 2);
    // The successor certificate and its lists bring them back, in any order.
    for store in [&mut s, &mut reloaded] {
        offer(store, w1n);
        assert_eq!(
            store.stored(&w.key_id).count(),
            0,
            "the list waits for its certificate"
        );
        offer(store, c1);
        assert_eq!(store.stored(&w.key_id).count(), 2);
        assert_eq!(store.unadmitted(&w.key_id).count(), 0);
        assert_eq!(store.floor(), Some(1));
        assert_eq!(store.status(&w.key_id), HeadStatus::Current);
    }
    assert_eq!(s.snapshot(&w.key_id), reloaded.snapshot(&w.key_id));

    // With the successor certificate already held, a list that is live when it arrives brings them back by itself: the two
    // unadmitted records are the ones looked at.
    let mut u = unbounded(&w);
    for f in [w1o, w2x, r1, b2, rv, c1] {
        offer(&mut u, f);
    }
    assert_eq!(
        (u.stored(&w.key_id).count(), u.unadmitted(&w.key_id).count()),
        (0, 2)
    );
    let before = u.examined();
    offer(&mut u, w1n);
    assert_eq!(u.examined() - before, 2);
    assert_eq!(
        (u.stored(&w.key_id).count(), u.unadmitted(&w.key_id).count()),
        (2, 0)
    );
    assert_eq!(u.snapshot(&w.key_id), s.snapshot(&w.key_id));
}

#[test]
fn a_revocation_is_retained_before_its_certificate_and_a_second_certificate_for_a_serial_voids_it()
{
    let w = World::new();
    let c1 = w.cert("E10bC1");
    let rv1 = w.revoke("rv1", "E10bC1");
    let w1 = w.list("W1", 1, "ab").cert("E10bC1").mk();
    let r1 = w.rec("r1", "a", 1, 1, &[]).mk();
    // Revocation first, then the list, then the certificate: the list never counts.
    let mut s = unbounded(&w);
    for f in [&rv1, &w1, &r1, &c1] {
        offer(&mut s, f);
    }
    assert_eq!((s.floor(), s.stored(&w.key_id).count()), (None, 0));
    // A second certificate for serial 1 (the setup serial) with another key voids it: lists under it stop counting.
    let w2 = w.list("W2", 1, "ab").mk();
    let mut t = unbounded(&w);
    offer(&mut t, &w2);
    assert_eq!(t.floor(), Some(1));
    let other = crate::d1::cert::StewardCert::issue(
        &ed25519_dalek::SigningKey::from_bytes(blake3::hash(b"d1c78 root").as_bytes()),
        &w.realm_id,
        1,
        &w.writer_key("somebody").verifying_key(),
        &crate::d1::seal::DeviceSealKey::from_bytes([0x66; 32]).public(),
    )
    .unwrap();
    t.add_certificate(&other).unwrap();
    assert_eq!(t.floor(), None, "a faulted serial counts for nothing");
}

// ---- the writer operations --------------------------------------------------------------------------------------

fn setup_two(w: &World) -> (CasMutableStore, CasMutableStore) {
    let mut a = unbounded(w);
    let mut b = unbounded(w);
    let l = w.list("W1", 1, "abc").mk();
    offer(&mut a, &l);
    offer(&mut b, &l);
    (a, b)
}

#[test]
fn a_write_is_the_head_and_settling_conflicts_is_a_record_that_replicates() {
    let w = spec();
    let (mut a, mut b) = setup_two(&w);
    let kid = w.key_id;
    let (wa, wb) = (w.wk("a"), w.wk("b"));

    let r1 = a.write(&wa, kid, &w.block(1, "v1")).unwrap();
    assert_eq!((r1.rev, r1.epoch, r1.wseq, r1.parents.len()), (1, 1, 1, 0));
    assert_eq!(a.head(&kid).unwrap().record_hash, r1.record_hash());
    b.sync_from(&a);
    let ra = a.write(&wa, kid, &w.block(1, "from-a")).unwrap();
    assert_eq!(
        (ra.rev, ra.wseq, ra.parents.clone()),
        (2, 2, vec![r1.record_hash()])
    );
    let rb = b.write(&wb, kid, &w.block(1, "from-b")).unwrap();
    assert_eq!(
        (rb.rev, rb.wseq, rb.parents.clone()),
        (2, 1, vec![r1.record_hash()])
    );
    a.sync_from(&b);
    b.sync_from(&a);
    assert_eq!(a.snapshot(&kid), b.snapshot(&kid));
    assert_eq!(a.conflicts(&kid).len(), 1);

    // Only a conflict can be settled.
    let head = a.head(&kid).unwrap().record_hash;
    assert_eq!(
        a.resolve_conflict(&wa, kid, &[head], &w.block(1, "x"))
            .unwrap_err(),
        D1Error::ConflictNotFound
    );
    assert_eq!(
        a.resolve_conflict(&wa, kid, &[], &w.block(1, "x"))
            .unwrap_err(),
        D1Error::ConflictNotFound
    );
    assert_eq!(
        a.resolve_conflict(&wa, kid, &[[9; 32]], &w.block(1, "x"))
            .unwrap_err(),
        D1Error::ConflictNotFound
    );

    let chosen = a.conflicts(&kid);
    let m = a
        .resolve_conflict(&wa, kid, &chosen, &w.block(1, "merged"))
        .unwrap();
    assert_eq!(a.head(&kid).unwrap().record_hash, m.record_hash());
    assert!(a.conflicts(&kid).is_empty());
    assert!(m.parents.windows(2).all(|p| p[0] < p[1]));
    // The settlement is a record: it replicates, and the other replica agrees with no conflict left.
    b.sync_from(&a);
    assert_eq!(b.head(&kid).unwrap().record_hash, m.record_hash());
    assert!(b.conflicts(&kid).is_empty());
    assert_eq!(a.snapshot(&kid), b.snapshot(&kid));
    // Both settled records are still stored.
    assert!(
        b.record(&kid, &ra.record_hash()).is_some() && b.record(&kid, &rb.record_hash()).is_some()
    );
}

#[test]
fn a_write_needs_an_eligible_writer_the_floor_epoch_and_this_partitions_block() {
    let w = spec();
    let mut s = unbounded(&w);
    let kid = w.key_id;
    let blk = |epoch, label: &str| w.block(epoch, label);
    // No list yet: nobody is a writer.
    assert_eq!(
        s.write(&w.wk("a"), kid, &blk(1, "x")).unwrap_err(),
        D1Error::NotAWriter
    );
    offer(&mut s, &w.list("W1", 1, "ab").mk());
    assert_eq!(
        s.write(&w.wk("z"), kid, &blk(1, "x")).unwrap_err(),
        D1Error::NotAWriter
    );
    // A block sealed at another epoch or for another partition is refused before anything is signed.
    for bad in [blk(2, "x"), D1Block_for(&w, &w.other_tag, 1, "x")] {
        assert!(matches!(
            s.write(&w.wk("a"), kid, &bad),
            Err(D1Error::InvalidPartition(_))
        ));
    }
    assert_eq!(s.stored(&kid).count(), 0);
    assert_eq!(
        s.blocks().count(),
        0,
        "a refused write leaves no block behind"
    );
    s.write(&w.wk("a"), kid, &blk(1, "ok")).unwrap();

    // Banned: four records with one wseq are three forks, the limit; five are four forks and ban the writer.
    for (n, banned) in [(4usize, false), (5, true)] {
        let mut t = unbounded(&w);
        offer(&mut t, &w.list("W1", 1, "ab").mk());
        for i in 0..n {
            offer(&mut t, &w.rec(&format!("f{i}"), "b", 1, 1, &[]).mk());
        }
        assert_eq!(
            t.banned(&kid).contains(&w.writer_pub("b")),
            banned,
            "{n} records at one wseq"
        );
        if banned {
            assert_eq!(
                t.write(&w.wk("b"), kid, &blk(1, "x")).unwrap_err(),
                D1Error::WriterBanned
            );
            assert!(t.write(&w.wk("a"), kid, &blk(1, "y")).is_ok());
        }
    }
}

#[allow(non_snake_case)]
fn D1Block_for(
    w: &World,
    tag: &crate::d1::keys::PartitionTag,
    epoch: u64,
    label: &str,
) -> crate::d1::block::D1Block {
    crate::d1::block::D1Block::from_canonical_bytes(&w.block_bytes(tag, epoch, label)).unwrap()
}

#[test]
fn a_merge_names_at_most_sixteen_records() {
    let w = spec();
    let mut s = unbounded(&w);
    let names: Vec<String> = (0..16).map(|i| format!("w{i}")).collect();
    let refs: Vec<&str> = names.iter().map(|n| n.as_str()).collect();
    offer(&mut s, &w.list_of("W1", 1, &refs).mk());
    // 16 writers each write a root: 16 candidates. One writer also forks once: 17.
    for n in &names {
        offer(&mut s, &w.rec(&format!("r-{n}"), n, 1, 1, &[]).mk());
    }
    offer(&mut s, &w.rec("extra", "w0", 1, 1, &[]).mk());
    assert_eq!(s.conflicts(&w.key_id).len(), 16);
    let chosen = s.conflicts(&w.key_id);
    // The head, sixteen conflicts and the writer's own newest record: more than sixteen parents.
    let err = s
        .resolve_conflict(&w.wk("w5"), w.key_id, &chosen, &w.block(1, "merge"))
        .unwrap_err();
    assert!(matches!(err, D1Error::TooLarge(_)), "{err:?}");
    // Settling in two steps works.
    let first = &chosen[..8];
    let m = s
        .resolve_conflict(&w.wk("w5"), w.key_id, first, &w.block(1, "merge1"))
        .unwrap();
    assert_eq!(s.head(&w.key_id).unwrap().record_hash, m.record_hash());
    // The merge is the head; the other eight conflicts remain until they are settled too.
    assert_eq!(s.conflicts(&w.key_id).len(), 16 - first.len());
}

#[test]
fn the_steward_removes_writers_by_listing_the_next_epoch_without_them() {
    let w = spec();
    let mut s = unbounded(&w);
    let kid = w.key_id;
    let steward = w.signer("C0");
    // No list, no floor: nothing to rotate.
    assert!(matches!(
        s.remove_writer(steward, &ledger_of(&w, &s), &[w.writer_pub("a")]),
        Err(D1Error::KeyMissing(_))
    ));
    offer(&mut s, &w.list("W1", 1, "abc").mk());
    let r1 = s.write(&w.wk("a"), kid, &w.block(1, "v1")).unwrap();
    let rb = s.write(&w.wk("b"), kid, &w.block(1, "vb")).unwrap();
    // A key that is not listed is skipped; the call returns the keys it did remove.
    let removal = s
        .remove_writer(
            steward,
            &ledger_of(&w, &s),
            &[w.writer_pub("b"), [0xee; 32]],
        )
        .unwrap();
    assert_eq!(removal.removed, vec![w.writer_pub("b")]);
    let list = removal.list;
    assert_eq!(list.epoch, 2);
    assert_eq!(list.writers.len(), 2);
    assert_eq!(s.floor(), Some(2));
    assert!(s.removed_writers().contains(&w.writer_pub("b")));
    // b's old record stays stored (honest history stays valid); b cannot write any more.
    assert!(s.record(&kid, &rb.record_hash()).is_some());
    assert_eq!(
        s.write(&w.wk("b"), kid, &w.block(2, "again")).unwrap_err(),
        D1Error::NotAWriter
    );
    let r3 = s.write(&w.wk("c"), kid, &w.block(2, "vc")).unwrap();
    assert_eq!(s.head(&kid).unwrap().record_hash, r3.record_hash());
    assert_eq!(r3.epoch, 2);
    // A removed key is never listed again.
    assert!(s.add_writer(steward, &w.writer_pub("b")).is_err());
    // Adding re-issues the floor list as a superset, with no rotation.
    let sup = s.add_writer(steward, &w.writer_pub("d")).unwrap();
    assert_eq!((sup.epoch, sup.writers.len()), (2, 3));
    assert!(s.eligible_writers().contains(&w.writer_pub("d")));
    // The last writers are removed by an empty list.
    let empty = s
        .remove_writer(
            steward,
            &ledger_of(&w, &s),
            &[w.writer_pub("a"), w.writer_pub("c"), w.writer_pub("d")],
        )
        .unwrap();
    let mut gone = vec![w.writer_pub("a"), w.writer_pub("c"), w.writer_pub("d")];
    gone.sort_unstable();
    assert_eq!(empty.removed, gone, "every key it removed, in order");
    assert!(empty.list.writers.is_empty());
    assert_eq!(s.floor(), Some(3));
    assert_eq!(s.head(&kid), None, "every record is by a removed writer");
    assert_eq!(s.status(&kid), HeadStatus::None);
    assert!(s.orphans(&kid).contains(&r3.record_hash()));
    let _ = r1;
}

#[test]
fn a_removal_that_removes_no_one_is_refused_and_a_full_partition_refuses_one_more_writer() {
    let w = World::new(); // at most 4 writers
    let mut s = unbounded(&w);
    let steward = w.signer("C0");
    offer(&mut s, &w.list("W1", 1, "abcd").mk());
    let before = s.snapshot(&w.key_id);
    // No key named, a key that is not listed, a key listed nowhere: nobody would be removed, so nothing is issued.
    for keys in [vec![], vec![[0xee; 32]], vec![w.writer_pub("z")]] {
        assert_eq!(
            s.remove_writer(steward, &ledger_of(&w, &s), &keys)
                .unwrap_err(),
            D1Error::NotAWriter
        );
        assert_eq!(s.snapshot(&w.key_id), before, "{keys:?}");
        assert_eq!(s.floor(), Some(1));
    }
    assert!(matches!(
        s.add_writer(steward, &w.writer_pub("e")),
        Err(D1Error::TooManyDevices(4))
    ));
    assert_eq!(s.eligible_writers().len(), 4);
    // A key that was removed is no longer listed: naming it again, alone, is refused.
    let r = s
        .remove_writer(steward, &ledger_of(&w, &s), &[w.writer_pub("d")])
        .unwrap();
    assert_eq!((r.list.epoch, r.list.writers.len()), (2, 3));
    assert_eq!(
        s.remove_writer(steward, &ledger_of(&w, &s), &[w.writer_pub("d")])
            .unwrap_err(),
        D1Error::NotAWriter
    );
    assert_eq!(s.floor(), Some(2));
}

/// The ledger's floor for a steward whose store is at the ledger.
fn ledger_of(w: &World, s: &CasMutableStore) -> EpochFloor {
    EpochFloor {
        tag: w.tag,
        epoch: s.floor().unwrap_or(0),
        ledger_seq: 1,
        issued_at: 1_000,
    }
}

/// What a store answers, and what a store rebuilt from the facts it persists answers: they must be the same.
fn assert_view_is_a_function_of_the_facts(w: &World, s: &CasMutableStore, what: &str) {
    let mut reloaded = unbounded(w);
    reloaded.import_facts(s.persisted_facts());
    assert_eq!(s.floor(), reloaded.floor(), "{what}: floor");
    assert_eq!(
        s.eligible_writers(),
        reloaded.eligible_writers(),
        "{what}: eligible"
    );
    assert_eq!(
        s.removed_writers(),
        reloaded.removed_writers(),
        "{what}: removed"
    );
    assert_eq!(
        s.snapshot(&w.key_id),
        reloaded.snapshot(&w.key_id),
        "{what}: snapshot"
    );
}

#[test]
fn a_removal_is_refused_before_anything_changes_when_a_live_list_for_a_later_epoch_is_held() {
    let w = World::new();
    let mut s = unbounded(&w);
    // Epoch 1 and epoch 3 are held; epoch 2 is not: epoch 3 waits for its predecessor.
    for f in [w.list("W1", 1, "ab").mk(), w.list("W3", 3, "ab").mk()] {
        offer(&mut s, &f);
    }
    assert_eq!(s.floor(), Some(1));
    let before = (s.snapshot(&w.key_id), s.persisted_facts());
    let err = s
        .remove_writer(w.signer("C0"), &ledger_of(&w, &s), &[w.writer_pub("b")])
        .unwrap_err();
    let D1Error::InvalidWriterList(why) = &err else {
        panic!("{err:?}")
    };
    assert!(
        why.contains("later epoch"),
        "the error names the cause: {why}"
    );
    assert_eq!((s.snapshot(&w.key_id), s.persisted_facts()), before);
    assert_eq!(s.floor(), Some(1));
    assert_view_is_a_function_of_the_facts(&w, &s, "after the refusal");
}

#[test]
fn a_steward_store_issues_the_next_epoch_only_from_the_ledgers_floor() {
    let w = World::new();
    let steward = w.signer("C0");
    let w1 = w.list("W1", 1, "abc").mk();
    // The ledger removed `c` at epoch 2; this steward store never saw that list.
    let w2 = w.list("W2", 2, "ab").mk();
    let mut stale = unbounded(&w);
    offer(&mut stale, &w1);
    let at = |epoch: u64, tag: crate::d1::keys::PartitionTag| EpochFloor {
        tag,
        epoch,
        ledger_seq: 2,
        issued_at: 1_000,
    };
    let before = (stale.snapshot(&w.key_id), stale.persisted_facts());
    assert_eq!(
        stale
            .remove_writer(steward, &at(2, w.tag), &[w.writer_pub("b")])
            .unwrap_err(),
        D1Error::StaleFloor
    );
    // A ledger floor behind the store's, or for another partition, is not this store's ledger.
    for floor in [at(0, w.tag), at(1, w.other_tag)] {
        let err = stale
            .remove_writer(steward, &floor, &[w.writer_pub("b")])
            .unwrap_err();
        assert!(matches!(err, D1Error::InvalidPartition(_)), "{err:?}");
    }
    assert_eq!((stale.snapshot(&w.key_id), stale.persisted_facts()), before);
    // Once the store holds what the ledger holds, the removal builds on it: `c` stays removed and `b` goes.
    offer(&mut stale, &w2);
    let removal = stale
        .remove_writer(steward, &at(2, w.tag), &[w.writer_pub("b")])
        .unwrap();
    assert_eq!((removal.list.epoch, removal.list.writers.len()), (3, 1));
    assert_eq!(
        stale.eligible_writers().iter().collect::<Vec<_>>(),
        vec![&w.writer_pub("a")]
    );
    assert!(stale.removed_writers().contains(&w.writer_pub("c")));
}

#[test]
fn only_a_live_list_for_a_later_epoch_stands_in_the_way_and_only_the_next_epochs_list_is_admitted()
{
    let w = World::new();
    let mut s = unbounded(&w);
    // A list for epoch 3 under a certificate that is revoked counts for nothing: it is not in the way.
    for f in [
        w.list("W1", 1, "ab").mk(),
        w.cert("E10bC1"),
        w.list("W3", 3, "ab").cert("E10bC1").mk(),
        w.revoke("RvC1", "E10bC1"),
    ] {
        offer(&mut s, &f);
    }
    // A list for any epoch but the next is refused, and nothing changes.
    let before = (s.snapshot(&w.key_id), s.persisted_facts());
    let wrong = crate::d1::head::WriterRemoval {
        list: as_list(&w.list("W3b", 3, "a").mk()),
        removed: vec![w.writer_pub("b")],
    };
    assert!(matches!(
        s.admit_planned(&wrong),
        Err(D1Error::InvalidWriterList(_))
    ));
    assert_eq!((s.snapshot(&w.key_id), s.persisted_facts()), before);
    let removal = s
        .remove_writer(w.signer("C0"), &ledger_of(&w, &s), &[w.writer_pub("b")])
        .unwrap();
    assert_eq!((removal.list.epoch, s.floor()), (2, Some(2)));
    assert_view_is_a_function_of_the_facts(&w, &s, "after the removal");
}

#[test]
fn a_live_list_that_is_dropped_leaves_a_view_that_is_the_same_as_a_reload_of_what_remains() {
    let w = World::new();
    let mut s = unbounded(&w);
    let r1 = w.rec("r1", "a", 1, 1, &[]).mk();
    let b2 = w.rec("b2", "b", 1, 1, &[&r1]).mk();
    let a3 = w.rec("a3", "a", 2, 2, &[&r1]).mk();
    for f in [w.list("W1", 1, "ab").mk(), r1, b2] {
        offer(&mut s, &f);
    }
    // A list for epoch 2 that removes `b` is held, a record by `a` at epoch 2 is stored on it ...
    let w2 = w.list("W2", 2, "a").mk();
    offer(&mut s, &w2);
    offer(&mut s, &a3);
    assert_eq!((s.floor(), s.stored(&w.key_id).count()), (Some(2), 3));
    // ... and dropping it again recomputes everything that was derived from it.
    let list = as_list(&w2);
    s.discard_live(&list);
    assert_eq!(s.floor(), Some(1));
    assert_eq!(s.stored(&w.key_id).count(), 2);
    assert_eq!(s.unadmitted(&w.key_id).count(), 1, "kept, not lost");
    assert!(s.removed_writers().is_empty());
    assert_view_is_a_function_of_the_facts(&w, &s, "after dropping a live list");
    // The list comes back: so does the record.
    offer(&mut s, &w2);
    assert_eq!((s.floor(), s.stored(&w.key_id).count()), (Some(2), 3));
}

#[test]
fn a_removal_whose_list_does_not_take_effect_is_refused_and_leaves_the_store_as_it_was() {
    // `C0` signs the removal, but it is revoked here and the lists that count come from the successor certificate.
    let w = World::new();
    let mut s = unbounded(&w);
    for f in [
        w.cert("E10bC1"),
        w.list("W1", 1, "abc").cert("E10bC1").mk(),
        w.revoke("RvC0", "C0"),
    ] {
        offer(&mut s, &f);
    }
    assert_eq!(s.floor(), Some(1));
    let before = (
        s.snapshot(&w.key_id),
        s.offered_facts(),
        s.persisted_facts(),
    );
    let err = s
        .remove_writer(w.signer("C0"), &ledger_of(&w, &s), &[w.writer_pub("b")])
        .unwrap_err();
    assert!(matches!(err, D1Error::InvalidWriterList(_)), "{err:?}");
    assert_eq!(
        (
            s.snapshot(&w.key_id),
            s.offered_facts(),
            s.persisted_facts()
        ),
        before,
        "the list that did not count is not kept"
    );
    // A certificate that is not held here at all: the list would be held unchecked and count for nothing.
    let err = s
        .remove_writer(w.signer("CX"), &ledger_of(&w, &s), &[w.writer_pub("b")])
        .unwrap_err();
    assert!(matches!(err, D1Error::InvalidWriterList(_)), "{err:?}");
    assert_eq!(
        (
            s.snapshot(&w.key_id),
            s.offered_facts(),
            s.persisted_facts()
        ),
        before
    );
    // The same call under the certificate that counts works.
    let ok = s
        .remove_writer(w.signer("E10bC1"), &ledger_of(&w, &s), &[w.writer_pub("b")])
        .unwrap();
    assert_eq!(ok.removed, vec![w.writer_pub("b")]);
    assert_eq!(s.floor(), Some(2));
    // A list that was already held (a void one, byte for byte the list the call plans) is not discarded by a refused call:
    // the store keeps what it had.
    let void = w.list("W3", 3, "c").cert("C0").mk();
    offer(&mut s, &void);
    let held = s.snapshot(&w.key_id);
    assert!(held
        .steward_facts
        .contains(&[&b"L"[..], &wire(&void)].concat()));
    let planned = s
        .remove_writer(w.signer("C0"), &ledger_of(&w, &s), &[w.writer_pub("a")])
        .unwrap_err();
    assert!(matches!(planned, D1Error::InvalidWriterList(_)));
    assert_eq!(s.snapshot(&w.key_id), held);
}

// ---- the rule's own numbers --------------------------------------------------------------------------------------

#[test]
fn the_rules_own_numbers_are_a_fork_limit_of_three_and_sixteen_writers() {
    let w = spec();
    assert_eq!((Limits::SPEC.fork_limit, Limits::SPEC.max_writers), (3, 16));
    // Two lists for one epoch whose union is 17: a steward fault, nothing refused.
    let first: Vec<String> = (0..9).map(|i| format!("p{i}")).collect();
    let second: Vec<String> = (8..17).map(|i| format!("p{i}")).collect();
    let (f1, f2): (Vec<&str>, Vec<&str>) = (
        first.iter().map(|n| n.as_str()).collect(),
        second.iter().map(|n| n.as_str()).collect(),
    );
    let mut s = unbounded(&w);
    offer(&mut s, &w.list_of("L1", 1, &f1).mk());
    assert!(!s.steward_fault());
    offer(&mut s, &w.list_of("L2", 1, &f2).mk());
    assert!(s.steward_fault());
    assert_eq!(s.writers_at(1).unwrap().len(), 17);
    // Every writer of the union is eligible (nothing is refused), and a 17-writer list does not parse.
    assert_eq!(s.eligible_writers().len(), 17);
    let too_many: Vec<String> = (0..17).map(|i| format!("q{i}")).collect();
    let refs: Vec<&str> = too_many.iter().map(|n| n.as_str()).collect();
    let big = w.list_of("big", 1, &refs).mk();
    let Fact::List(bl) = &*big else {
        unreachable!()
    };
    assert!(matches!(
        crate::d1::writer_list::WriterList::from_bytes(&bl.list.to_bytes()),
        Err(D1Error::InvalidWriterList(_))
    ));
    let mut t = unbounded(&w);
    assert!(matches!(
        t.add_list(&bl.list),
        Err(D1Error::InvalidWriterList(_))
    ));
}

// ---- reading side -----------------------------------------------------------------------------------------------

fn store_of(w: &World, id: &str) -> CasMutableStore {
    let mut s = unbounded(w);
    for f in scenario_facts(w, id) {
        offer(&mut s, &f);
    }
    s
}

#[test]
fn reading_is_fresh_for_a_day_away_and_a_week_at_home_and_fails_closed_after() {
    let w = World::new();
    let (cur, low, none) = (store_of(&w, "S11"), store_of(&w, "S12"), store_of(&w, "S8"));
    let d = 86_400u64;
    assert_eq!((MAX_AGE_AWAY_SECS, MAX_AGE_HOME_SECS), (d, 7 * d));
    let floor = |epoch, issued_at| EpochFloor {
        tag: w.tag,
        epoch,
        ledger_seq: 5,
        issued_at,
    };
    use ReadStatus::*;
    // (store, ledger epoch, issued_at, now, at_home, expected)
    let rows = [
        (&cur, 2, 0, 3600, false, Current),
        (&cur, 2, 0, d, false, Current), // fresh up to and including issued_at + max_age
        (&cur, 2, 0, d + 1, false, Stale),
        (&cur, 2, 0, d + 1, true, Current),
        (&cur, 2, 0, 7 * d, true, Current),
        (&cur, 2, 0, 7 * d + 1, true, Stale),
        (&cur, 3, 0, 60, true, Stale), // the ledger names epoch 3; no live list for it is held here
        (&low, 2, 0, 60, false, BelowFloor),
        (&none, 2, 0, 60, false, None),
        (&none, 2, 0, d + 1, false, Stale),
    ];
    for (i, (s, epoch, issued, now, home, want)) in rows.into_iter().enumerate() {
        assert_eq!(
            s.read_status(&w.key_id, &floor(epoch, issued), now, home),
            want,
            "row {}",
            i + 1
        );
        assert_eq!(
            s.floor_is_fresh(&floor(epoch, issued), now, home),
            want != Stale,
            "row {}",
            i + 1
        );
    }
    // A ledger floor for another partition is never fresh; a clock behind the ledger is not older than the window;
    // the largest timestamps do not overflow.
    let mut other = floor(2, 0);
    other.tag = w.other_tag;
    assert_eq!(cur.read_status(&w.key_id, &other, 60, true), Stale);
    assert_eq!(
        cur.read_status(&w.key_id, &floor(2, 1_000), 10, false),
        Current
    );
    assert_eq!(
        cur.read_status(&w.key_id, &floor(2, u64::MAX), u64::MAX, false),
        Current
    );
    assert_eq!(
        cur.read_status(&w.key_id, &floor(2, 0), u64::MAX, true),
        Stale
    );
    // An epoch of 0 asks nothing of the floor; a key that was never written reads as none, not as stale.
    assert_eq!(cur.read_status(&[9; 16], &floor(0, 0), 5, false), None);
    let st = to_st(&w, &cur.snapshot(&w.key_id));
    assert_eq!(st.status, HeadStatus::Current);
}

#[test]
fn the_keys_held_and_the_record_at_the_head_can_be_listed() {
    let w = spec();
    let mut s = unbounded(&w);
    assert_eq!(s.key_ids().count(), 0);
    assert!(s.head_record(&w.key_id).is_none());
    offer(&mut s, &w.list("W1", 1, "a").mk());
    let r = s.write(&w.wk("a"), w.key_id, &w.block(1, "v")).unwrap();
    let other = [7u8; 16];
    assert_eq!(s.key_ids().copied().collect::<Vec<_>>(), vec![w.key_id]);
    assert_eq!(s.head_record(&w.key_id), Some(&r));
    assert!(s.head_record(&other).is_none());
    let r2 = s.write(&w.wk("a"), other, &w.block(1, "v2")).unwrap();
    assert_eq!(s.key_ids().count(), 2);
    assert_eq!(s.head_record(&other), Some(&r2));
}

#[test]
fn a_merge_of_exactly_sixteen_parents_is_written() {
    let w = spec();
    let mut s = unbounded(&w);
    let names: Vec<String> = (0..16).map(|i| format!("w{i}")).collect();
    let refs: Vec<&str> = names.iter().map(|n| n.as_str()).collect();
    offer(&mut s, &w.list_of("W1", 1, &refs).mk());
    for n in &names {
        offer(&mut s, &w.rec(&format!("r-{n}"), n, 1, 1, &[]).mk());
    }
    let head = s.head(&w.key_id).unwrap().record_hash;
    let mut chosen = s.conflicts(&w.key_id);
    assert_eq!(chosen.len(), 15);
    // The head, fifteen conflicts, and the writer's own record (one of them): sixteen parents, which is allowed.
    let own = s
        .stored(&w.key_id)
        .find(|r| r.writer_pub == w.writer_pub("w3"))
        .unwrap()
        .record_hash();
    chosen.retain(|c| *c != own);
    let m = if own == head {
        s.resolve_conflict(&w.wk("w3"), w.key_id, &chosen, &w.block(1, "m"))
    } else {
        chosen.push(own);
        s.resolve_conflict(&w.wk("w3"), w.key_id, &chosen, &w.block(1, "m"))
    }
    .unwrap();
    assert_eq!(m.parents.len(), 16);
    assert_eq!(s.head(&w.key_id).unwrap().record_hash, m.record_hash());
    assert!(s.conflicts(&w.key_id).is_empty());
}

#[test]
fn a_writer_can_be_added_up_to_the_limit_and_no_further() {
    let w = World::new(); // at most 4 writers
    let mut s = unbounded(&w);
    let steward = w.signer("C0");
    offer(&mut s, &w.list("W1", 1, "abc").mk());
    let l = s.add_writer(steward, &w.writer_pub("d")).unwrap();
    assert_eq!(l.writers.len(), 4);
    assert_eq!(s.eligible_writers().len(), 4);
    // Adding one already listed changes nothing and is allowed at the limit.
    assert_eq!(
        s.add_writer(steward, &w.writer_pub("d"))
            .unwrap()
            .writers
            .len(),
        4
    );
    assert!(matches!(
        s.add_writer(steward, &w.writer_pub("e")),
        Err(D1Error::TooManyDevices(4))
    ));
    assert_eq!(s.eligible_writers().len(), 4);
}

#[test]
fn syncing_from_a_peer_that_still_counts_a_revoked_certificate_changes_nothing_here() {
    let w = World::new();
    let facts = scenario_facts(&w, "E10b");
    let [rv, w1o, w2x, r1, b2] = facts_named(
        &facts,
        &["E10bRv", "E10bW1o", "E10bW2x", "E10br1", "E10bb2"],
    )[..] else {
        unreachable!()
    };
    // This replica has the revocation: the records are unadmitted here.
    let mut s = unbounded(&w);
    for f in [w1o, w2x, r1, b2, rv] {
        offer(&mut s, f);
    }
    assert_eq!(
        (s.stored(&w.key_id).count(), s.unadmitted(&w.key_id).count()),
        (0, 2)
    );
    // The peer never heard of it, so it still stores them and offers them. Here they cannot be stored: they wait, and
    // what is kept as unadmitted stays kept.
    let mut peer = unbounded(&w);
    for f in [w1o, w2x, r1, b2] {
        offer(&mut peer, f);
    }
    assert_eq!(peer.stored(&w.key_id).count(), 2);
    let report = s.sync_from(&peer);
    assert_eq!(
        (report.applied, report.waiting, report.invalid.len()),
        (0, 2, 0)
    );
    assert_eq!(
        (s.stored(&w.key_id).count(), s.unadmitted(&w.key_id).count()),
        (0, 2)
    );
    assert_eq!(s.floor(), None);
}

#[test]
fn a_store_that_is_behind_offers_the_lists_that_wait_for_the_certificates_it_offers() {
    let w = World::new();
    let list = w.list("W1", 1, "ab").cert("E10bC1").mk();
    let copy = w.list("W1x", 1, "ab").cert("E10bC1").zero_sig().mk();
    let handle = crate::d1::cert::SharedCertStore::new(w.certs());
    let mut behind = CasMutableStore::with_limits(w.tag, handle.clone(), w.limits);
    let mut other = CasMutableStore::with_limits(w.other_tag, handle.clone(), w.limits);
    offer(&mut behind, &list);
    offer(&mut behind, &copy);
    offer(&mut other, &w.cert("E10bC1"));
    assert!(behind.needs_certificate_sync());
    assert!(!other.needs_certificate_sync());
    // A third replica takes what the store that is behind offers: the certificate, and the list that waited for it (and not
    // the copy that does not verify under it).
    let offered = behind.offered_facts();
    assert_eq!(
        offered.certificates.len(),
        2,
        "the setup certificate and E10bC1"
    );
    let lists: Vec<Vec<u8>> = offered.lists.iter().map(|l| l.to_bytes()).collect();
    assert_eq!(lists, vec![wire(&list)]);
    let mut third = unbounded(&w);
    third.sync_from(&behind);
    assert_eq!(third.floor(), Some(1));
    assert_eq!(
        third
            .snapshot(&w.key_id)
            .steward_facts
            .iter()
            .filter(|b| b[0] == b'L')
            .count(),
        1
    );
    // Once in sync it offers the same.
    behind.sync_certificates();
    assert_eq!(
        behind
            .offered_facts()
            .lists
            .iter()
            .map(|l| l.to_bytes())
            .collect::<Vec<_>>(),
        lists
    );
    let _ = &mut other;
}

#[test]
fn adding_a_writer_says_so_when_the_list_does_not_count_and_leaves_the_store_as_it_was() {
    let w = World::new();
    let mut s = unbounded(&w);
    for f in [
        w.cert("E10bC1"),
        w.list("W1", 1, "ab").cert("E10bC1").mk(),
        w.revoke("RvC0", "C0"),
    ] {
        offer(&mut s, &f);
    }
    assert_eq!(s.floor(), Some(1));
    let before = (s.snapshot(&w.key_id), s.persisted_facts());
    // Signed under a certificate that is revoked, and under one that is not held at all: neither counts.
    for steward in ["C0", "CX"] {
        let err = s
            .add_writer(w.signer(steward), &w.writer_pub("c"))
            .unwrap_err();
        assert!(
            matches!(err, D1Error::InvalidWriterList(_)),
            "{steward}: {err:?}"
        );
        assert_eq!((s.snapshot(&w.key_id), s.persisted_facts()), before);
    }
    assert_view_is_a_function_of_the_facts(&w, &s, "after the refused additions");
    // Under the certificate that counts it is listed, and listing a key that is already listed is the same list.
    let list = s
        .add_writer(w.signer("E10bC1"), &w.writer_pub("c"))
        .unwrap();
    assert_eq!(list.writers.len(), 3);
    assert!(s.eligible_writers().contains(&w.writer_pub("c")));
    let again = s
        .add_writer(w.signer("E10bC1"), &w.writer_pub("c"))
        .unwrap();
    assert_eq!(again, list);
}
