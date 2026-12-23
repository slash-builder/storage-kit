//! Every scenario with its hand-computed answer, delivered in the given order, in the reverse order and in seeded random
//! orders, with each buffer size, asking for what is missing until nothing changes.

use super::exhaustive::{Rng, Universe};
use super::scenarios::{self, Expect, Scenario};
use super::support::{anti_entropy, offer, World, BUFFERS};
use crate::d1::head::HeadStatus;
use std::collections::BTreeSet;

/// Check a state against a scenario's hand-computed answer.
pub fn check_expect(w: &World, sc: &Scenario, st: &super::reference::St) {
    let e: &Expect = &sc.expect;
    let name = |h: &[u8; 32]| w.record_name(h);
    let names = |hs: &BTreeSet<[u8; 32]>| -> BTreeSet<String> { hs.iter().map(name).collect() };
    if let Some(head) = &e.head {
        assert_eq!(&st.head.map(|h| name(&h)), head, "{}: head", sc.id);
    }
    if let Some(c) = &e.conflicts {
        assert_eq!(&names(&st.conflicts), c, "{}: conflicts", sc.id);
    }
    if let Some(f) = e.floor {
        assert_eq!(st.floor, f, "{}: floor", sc.id);
    }
    if let Some(s) = e.status {
        assert_eq!(st.status, s, "{}: status", sc.id);
    }
    if let Some(b) = &e.banned {
        let got: BTreeSet<String> = st.banned.iter().map(|p| w.writer_name(p)).collect();
        assert_eq!(&got, b, "{}: banned", sc.id);
    }
    if let Some(o) = &e.orphans {
        assert_eq!(&names(&st.orphans), o, "{}: orphans", sc.id);
    }
    let excluded: BTreeSet<String> = sc
        .facts
        .iter()
        .filter_map(|f| match &**f {
            super::support::Fact::Rec(r) if !st.stored.contains(&r.hash) => Some(r.name.clone()),
            _ => None,
        })
        .collect();
    match &e.excluded {
        Some(x) => assert_eq!(&excluded, x, "{}: records not stored", sc.id),
        None => assert!(
            excluded.is_empty(),
            "{}: unexpectedly not stored: {excluded:?}",
            sc.id
        ),
    }
    assert_eq!(
        st.fault,
        e.fault.unwrap_or(false),
        "{}: steward fault",
        sc.id
    );
    // A status other than none means there is a head, and the other way round.
    assert_eq!(
        st.head.is_some(),
        st.status != HeadStatus::None,
        "{}",
        sc.id
    );
}

#[test]
fn every_scenario_has_its_answer_in_the_given_order_the_reverse_and_a_seeded_shuffle() {
    let w = World::new();
    let mut rng = Rng(77);
    let mut runs = 0;
    let all = scenarios::all(&w);
    assert!(all.len() >= 40, "{} scenarios", all.len());
    for sc in &all {
        let u = Universe::new(&w, sc);
        let want = u.reference(u.all_mask());
        let mut orders: Vec<Vec<usize>> = vec![
            u.position.clone(),
            u.position.iter().rev().copied().collect(),
        ];
        for _ in 0..4 {
            let mut o = u.position.clone();
            rng.shuffle(&mut o);
            orders.push(o);
        }
        for order in orders {
            for cap in BUFFERS {
                let mut store = w.store(cap);
                for &i in &order {
                    offer(&mut store, &u.facts[i]);
                }
                anti_entropy(&mut store, &w, &u.facts);
                let st = u.state(&store);
                check_expect(&w, sc, &st);
                assert_eq!(
                    st, want,
                    "{} (buffer {cap}): differs from the reference",
                    sc.id
                );
                runs += 1;
            }
        }
    }
    eprintln!("{} scenarios, {runs} golden runs", all.len());
}

#[test]
fn the_reference_agrees_with_every_hand_computed_answer() {
    // The oracle the exhaustive harness trusts must itself match the hand-computed answers.
    let w = World::new();
    for sc in scenarios::all(&w) {
        let u = Universe::new(&w, &sc);
        check_expect(&w, &sc, &u.reference(u.all_mask()));
    }
}

#[test]
fn a_replica_that_never_asks_again_for_what_it_lacked_ends_in_different_states_by_design() {
    // Re-request is part of the rule's contract: with no buffer and no asking again, a record that arrives before its parent
    // is lost, so the outcome depends on the order. The reference counts 3 outcomes for S4a and 12 for S7.
    let w = World::new();
    let all = scenarios::all(&w);
    let s4a = all.iter().find(|s| s.id == "S4a").unwrap();
    assert_eq!(super::exhaustive::outcomes_without_re_request(&w, s4a), 3);
    let s7 = all.iter().find(|s| s.id == "S7").unwrap();
    assert_eq!(super::exhaustive::outcomes_without_re_request(&w, s7), 12);
}

#[test]
fn the_crates_own_scenarios_have_their_answers_in_every_delivery_order() {
    let w = World::new();
    let extra = scenarios::extra(&w);
    assert!(!extra.is_empty());
    let mut c = super::exhaustive::Counters::default();
    for sc in &extra {
        let u = Universe::new(&w, sc);
        check_expect(&w, sc, &u.reference(u.all_mask()));
        super::exhaustive::explore(&w, sc, &mut c);
    }
    assert!(c.orders > 0);
}
