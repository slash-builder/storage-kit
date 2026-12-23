//! Every delivery order of a small universe, against the reference.
//!
//! For each universe (a scenario's facts) and each of three buffer sizes for waiting records (unbounded, none, two), every
//! distinct order the facts can be delivered in is tried by depth-first search, so shared prefixes are computed once. In
//! every state reached:
//!
//! * the replica's state is a function of what it holds: it equals the reference's state for exactly the facts it holds;
//! * with an unbounded buffer it equals the reference's state for the *set* of facts delivered so far, whatever the order;
//! * with a bounded buffer it stores nothing the rule would not admit from the set delivered;
//! * every property of the rule holds (the stored set is closed and valid, the head is the best candidate, the candidates
//!   are the maxima of the eligible records, the bound on candidates, nothing is hidden, ...).
//!
//! At the end of every order (after the replica has asked for what it lacks until nothing changes) the state equals the
//! reference's state for all the facts, in every buffer variant.

use super::reference::{to_st, Reference, St};
use super::scenarios::{self, Scenario};
use super::support::{anti_entropy, offer, offer_among, Fact, World, BUFFERS, F};
use crate::d1::head::CasMutableStore;
use std::collections::HashMap;

#[derive(Default, Debug, Clone, Copy)]
pub struct Counters {
    pub orders: u64,
    pub nodes: u64,
    pub sampled: u64,
}

/// A universe: the distinct facts of a scenario and a memo of the reference's state for each subset of them.
pub struct Universe<'a> {
    pub w: &'a World,
    pub facts: Vec<F>,
    /// For each delivery position of the scenario, the index of its distinct fact.
    pub position: Vec<usize>,
    memo: std::cell::RefCell<HashMap<u32, St>>,
}

impl<'a> Universe<'a> {
    pub fn new(w: &'a World, sc: &Scenario) -> Self {
        let mut facts: Vec<F> = Vec::new();
        let mut position = Vec::new();
        for f in &sc.facts {
            match facts.iter().position(|g| g.key() == f.key()) {
                Some(i) => position.push(i),
                None => {
                    facts.push(f.clone());
                    position.push(facts.len() - 1);
                }
            }
        }
        Universe {
            w,
            facts,
            position,
            memo: Default::default(),
        }
    }

    /// The facts of the universe in `mask`: those a replica has been offered so far.
    pub fn delivered_facts(&self, mask: u32) -> Vec<&Fact> {
        (0..self.facts.len())
            .filter(|i| mask & (1 << i) != 0)
            .map(|i| &*self.facts[i])
            .collect()
    }

    pub fn all_mask(&self) -> u32 {
        (1u32 << self.facts.len()) - 1
    }

    /// The reference's state for the facts in `mask`, and the properties checked on it once.
    pub fn reference(&self, mask: u32) -> St {
        if let Some(s) = self.memo.borrow().get(&mask) {
            return s.clone();
        }
        let held: Vec<&Fact> = (0..self.facts.len())
            .filter(|i| mask & (1 << i) != 0)
            .map(|i| &*self.facts[i])
            .collect();
        let r = Reference::new(self.w);
        let st = r.state(&held);
        if let Err(e) = r.properties(&self.facts, &st) {
            panic!("the reference's own state breaks a property: {e}");
        }
        self.memo.borrow_mut().insert(mask, st.clone());
        st
    }

    /// The facts a replica holds, as a mask.
    pub fn held_mask(&self, store: &CasMutableStore) -> u32 {
        let snap = store.snapshot(&self.w.key_id);
        let mut mask = 0;
        for (i, f) in self.facts.iter().enumerate() {
            let held = match &**f {
                Fact::Rec(r) => snap.stored.contains(&r.hash),
                Fact::Block(b) => b.ok && store.block_bytes(&b.address).is_some(),
                Fact::List(l) => snap
                    .steward_facts
                    .contains(&[&b"L"[..], &l.list.to_bytes()].concat()),
                Fact::Cert(c) => snap
                    .steward_facts
                    .contains(&[&b"C"[..], &c.cert.to_bytes()].concat()),
                Fact::Revoke(r) => snap
                    .steward_facts
                    .contains(&[&b"R"[..], &r.revocation.to_bytes()].concat()),
            };
            if held {
                mask |= 1 << i;
            }
        }
        mask
    }

    pub fn state(&self, store: &CasMutableStore) -> St {
        to_st(self.w, &store.snapshot(&self.w.key_id))
    }

    pub fn show(&self, st: &St) -> String {
        format!(
            "head={:?} conflicts={:?} floor={} status={:?} banned={:?} orphans={:?} stored={:?} steward={:?} fault={}",
            st.head.map(|h| self.w.record_name(&h)),
            st.conflicts.iter().map(|h| self.w.record_name(h)).collect::<Vec<_>>(),
            st.floor,
            st.status,
            st.banned.iter().map(|b| self.w.writer_name(b)).collect::<Vec<_>>(),
            st.orphans.iter().map(|h| self.w.record_name(h)).collect::<Vec<_>>(),
            st.stored.iter().map(|h| self.w.record_name(h)).collect::<Vec<_>>(),
            st.steward,
            st.fault
        )
    }

    pub fn order_names(&self, order: &[usize]) -> Vec<String> {
        order
            .iter()
            .map(|i| self.facts[*i].name().to_string())
            .collect()
    }

    /// Check one replica's state after `delivered` (a mask of facts offered so far) under the given buffer size.
    fn check_node(
        &self,
        store: &CasMutableStore,
        delivered: u32,
        cap: usize,
        order: &[usize],
        sc: &str,
    ) {
        let st = self.state(store);
        let held = self.held_mask(store);
        let of_held = self.reference(held);
        assert_eq!(
            st,
            of_held,
            "{sc}: after {:?} (buffer {cap}) the state is not a function of what is held\n  replica: {}\n  reference: {}",
            self.order_names(order),
            self.show(&st),
            self.show(&of_held)
        );
        let of_delivered = self.reference(delivered);
        if cap == usize::MAX {
            assert_eq!(
                st,
                of_delivered,
                "{sc}: after {:?} (unbounded buffer) the state differs from the rule's state for the set\n  replica: {}\n  reference: {}",
                self.order_names(order),
                self.show(&st),
                self.show(&of_delivered)
            );
        } else {
            assert!(
                st.stored.is_subset(&of_delivered.stored),
                "{sc}: after {:?} (buffer {cap}) a record is stored that the rule does not admit",
                self.order_names(order)
            );
        }
    }
}

pub fn explore(w: &World, sc: &Scenario, counters: &mut Counters) {
    let u = Universe::new(w, sc);
    let full = u.reference(u.all_mask());
    for cap in BUFFERS {
        let remaining: Vec<usize> = u.position.clone();
        let mut order = Vec::new();
        let store = w.store(cap);
        dfs(
            &u, &store, remaining, 0, cap, &mut order, &full, sc.name, counters,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn dfs(
    u: &Universe,
    store: &CasMutableStore,
    mut remaining: Vec<usize>,
    delivered: u32,
    cap: usize,
    order: &mut Vec<usize>,
    full: &St,
    name: &str,
    counters: &mut Counters,
) {
    let mut seen = Vec::new();
    for i in 0..remaining.len() {
        let fi = remaining[i];
        if seen.contains(&fi) {
            continue;
        }
        seen.push(fi);
        let mut next = store.clone();
        offer_among(&mut next, &u.facts[fi], &u.delivered_facts(delivered));
        counters.nodes += 1;
        order.push(fi);
        let mask = delivered | (1 << fi);
        u.check_node(&next, mask, cap, order, name);
        let f = remaining.remove(i);
        if remaining.is_empty() {
            let mut leaf = next;
            anti_entropy(&mut leaf, u.w, &u.facts);
            let st = u.state(&leaf);
            assert_eq!(
                &st,
                full,
                "{name}: order {:?} (buffer {cap}) ends in a different state\n  replica: {}\n  reference: {}",
                u.order_names(order),
                u.show(&st),
                u.show(full)
            );
            counters.orders += 1;
        } else {
            dfs(
                u,
                &next,
                remaining.clone(),
                mask,
                cap,
                order,
                full,
                name,
                counters,
            );
        }
        remaining.insert(i, f);
        order.pop();
    }
}

/// A tiny deterministic generator (xorshift64*), so that sampled orders are the same on every run.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    pub fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            v.swap(i, self.below(i + 1));
        }
    }
}

/// For universes too large to enumerate: seeded random orders, every prefix checked, in every buffer variant.
pub fn sample(w: &World, sc: &Scenario, orders: usize, counters: &mut Counters) {
    let u = Universe::new(w, sc);
    let full = u.reference(u.all_mask());
    let mut rng = Rng(1220);
    for _ in 0..orders {
        let mut order = u.position.clone();
        rng.shuffle(&mut order);
        for cap in BUFFERS {
            let mut store = w.store(cap);
            let mut delivered = 0u32;
            let mut so_far = Vec::new();
            for &fi in &order {
                offer_among(&mut store, &u.facts[fi], &u.delivered_facts(delivered));
                delivered |= 1 << fi;
                so_far.push(fi);
                u.check_node(&store, delivered, cap, &so_far, sc.name);
            }
            anti_entropy(&mut store, w, &u.facts);
            let st = u.state(&store);
            assert_eq!(
                st,
                full,
                "{}: sampled order {:?} (buffer {cap}) ends in a different state\n  replica: {}\n  reference: {}",
                sc.name,
                u.order_names(&order),
                u.show(&st),
                u.show(&full)
            );
            counters.sampled += 1;
        }
    }
}

/// How many distinct final states a replica with no buffer reaches over every delivery order when it never asks again
/// for what it lacked: the reason re-request is part of the contract.
pub fn outcomes_without_re_request(w: &World, sc: &Scenario) -> usize {
    let u = Universe::new(w, sc);
    let mut outs: Vec<St> = Vec::new();
    fn rec(u: &Universe, store: &CasMutableStore, mut remaining: Vec<usize>, outs: &mut Vec<St>) {
        if remaining.is_empty() {
            let st = u.state(store);
            if !outs.contains(&st) {
                outs.push(st);
            }
            return;
        }
        let mut seen = Vec::new();
        for i in 0..remaining.len() {
            let fi = remaining[i];
            if seen.contains(&fi) {
                continue;
            }
            seen.push(fi);
            let mut next = store.clone();
            offer(&mut next, &u.facts[fi]);
            let f = remaining.remove(i);
            rec(u, &next, remaining.clone(), outs);
            remaining.insert(i, f);
        }
    }
    rec(&u, &w.store(0), u.position.clone(), &mut outs);
    outs.len()
}

/// A longer run, for when the code of the rule changes: `D1_HEAD_RULE_THOROUGH=1 cargo test` tries every delivery order of
/// the universes of 8 facts as well, relays every assignment, and runs more fuzz cases.
pub fn thorough() -> bool {
    std::env::var_os("D1_HEAD_RULE_THOROUGH").is_some()
}

/// A shorter run, for tools that run the tests many times (mutation testing): `D1_HEAD_RULE_QUICK=1` tries every delivery
/// order only of the universes of up to 6 facts.
pub fn quick() -> bool {
    std::env::var_os("D1_HEAD_RULE_QUICK").is_some()
}

/// The universes of at most this many facts are tried in every order; larger ones are sampled.
pub fn exhaustive_up_to() -> usize {
    if thorough() {
        8
    } else if quick() {
        6
    } else {
        7
    }
}

/// Run the universes whose position in the list is congruent to `part` modulo `of` (so that the parts can run in parallel).
pub fn run_part(w: &World, part: usize, of: usize) -> (Counters, usize, usize) {
    let mut c = Counters::default();
    let (mut exhaustive, mut sampled) = (0, 0);
    for (i, sc) in scenarios::all(w).into_iter().enumerate() {
        if i % of != part {
            continue;
        }
        if sc.facts.len() <= exhaustive_up_to() && !sc.sample {
            explore(w, &sc, &mut c);
            exhaustive += 1;
        } else {
            sample(w, &sc, 300, &mut c);
            sampled += 1;
        }
    }
    (c, exhaustive, sampled)
}

fn report(part: usize, of: usize) {
    let w = World::new();
    let (c, exhaustive, sampled) = run_part(&w, part, of);
    eprintln!(
        "exhaustive part {part}/{of}: {exhaustive} universes, {} orders x 3 buffer variants counted per variant, {} states checked; sampled: {sampled} universes, {} runs",
        c.orders / 3,
        c.nodes,
        c.sampled
    );
    assert!(exhaustive >= 5);
}

#[test]
fn every_delivery_order_of_every_small_universe_reaches_the_same_state_part_1() {
    report(0, 4);
}

#[test]
fn every_delivery_order_of_every_small_universe_reaches_the_same_state_part_2() {
    report(1, 4);
}

#[test]
fn every_delivery_order_of_every_small_universe_reaches_the_same_state_part_3() {
    report(2, 4);
}

#[test]
fn every_delivery_order_of_every_small_universe_reaches_the_same_state_part_4() {
    report(3, 4);
}
