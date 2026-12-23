//! Delivery that is not one record at a time: a long chain delivered newest first, peers that are behind or ahead of the
//! floor, a settlement that must reach a replica that never saw the fork, relays, and a seeded fuzz.

use super::exhaustive::{Rng, Universe};
use super::reference::{to_st, Reference};
use super::scenarios;
use super::support::{anti_entropy, offer, size, Fact, RecFact, World, F};
use crate::d1::head::CasMutableStore;
use std::rc::Rc;

fn full_exchange(w: &World, reps: &mut [CasMutableStore]) {
    loop {
        let before: Vec<_> = reps.iter().map(|r| size(r, w)).collect();
        for i in 0..reps.len() {
            for j in 0..reps.len() {
                if i != j {
                    let peer = reps[j].clone();
                    reps[i].sync_from(&peer);
                }
            }
        }
        let after: Vec<_> = reps.iter().map(|r| size(r, w)).collect();
        if before == after {
            return;
        }
    }
}

#[test]
fn lists_held_before_their_certificate_reach_a_replica_that_holds_only_the_certificate() {
    // Two replicas hold the list and a copy of its content under a signature that does not verify, neither holding the
    // certificate; the third holds only the certificate. A list whose certificate is not held is not offered, so the
    // exchange has to go through the certificate. Every replica ends holding the list that verifies and nothing else.
    let w = World::new();
    let c1 = w.cert("E10bC1");
    let genuine = w.list("W1", 1, "ab").cert("E10bC1").mk();
    let low = w.list("W1low", 1, "ab").cert("E10bC1").zero_sig().mk();
    let high = w.list("W1high", 1, "ab").cert("E10bC1").max_sig().mk();
    let mut reps = [
        w.store(usize::MAX),
        w.store(usize::MAX),
        w.store(usize::MAX),
    ];
    for f in [&genuine, &low] {
        offer(&mut reps[0], f);
    }
    for f in [&high, &genuine] {
        offer(&mut reps[1], f);
    }
    offer(&mut reps[2], &c1);
    // Three full rounds.
    for _ in 0..3 {
        for i in 0..3 {
            for j in 0..3 {
                if i != j {
                    let peer = reps[j].clone();
                    reps[i].sync_from(&peer);
                }
            }
        }
    }
    for (k, r) in reps.iter().enumerate() {
        assert_eq!(r.floor(), Some(1), "replica {k}");
        assert_eq!(r.unchecked_lists_len(), 0, "replica {k}");
        let held: Vec<Vec<u8>> = r
            .offered_facts()
            .lists
            .iter()
            .map(|l| l.to_bytes())
            .collect();
        assert_eq!(
            held,
            vec![match &*genuine {
                Fact::List(l) => l.list.to_bytes(),
                _ => unreachable!(),
            }],
            "replica {k}"
        );
        assert_eq!(
            r.snapshot(&w.key_id),
            reps[0].snapshot(&w.key_id),
            "replica {k}"
        );
    }
}

#[test]
fn a_chain_of_seventy_delivered_newest_first_does_not_freeze_the_key() {
    let w = World::new();
    let w1 = w.list("W1h1", 1, "a").mk();
    let mut chain: Vec<F> = Vec::new();
    for i in 1..=70u64 {
        let prev: Vec<&F> = chain.last().into_iter().collect();
        chain.push(w.rec(&format!("c{i}"), "a", 1, i, &prev).mk());
    }
    let mut facts = vec![w1.clone()];
    facts.extend(chain.iter().cloned());
    let r = Reference::new(&w);
    let refs: Vec<&Fact> = facts.iter().map(|f| &**f).collect();
    let want = to_st(&w, &{
        // The reference's state, as a snapshot would show it.
        let mut s = w.store(usize::MAX);
        for f in &facts {
            offer(&mut s, f);
        }
        s.snapshot(&w.key_id)
    });
    assert_eq!(r.state(&refs), want);
    assert_eq!(want.stored.len(), 70);

    let mut rng = Rng(70);
    let mut orders: Vec<Vec<F>> = vec![
        std::iter::once(w1.clone())
            .chain(chain.iter().rev().cloned())
            .collect(),
        facts.clone(),
        chain
            .iter()
            .rev()
            .cloned()
            .chain(std::iter::once(w1.clone()))
            .collect(),
    ];
    for _ in 0..8 {
        let mut o = facts.clone();
        rng.shuffle(&mut o);
        orders.push(o);
    }
    for o in &orders {
        for cap in [usize::MAX, 0, 8, 64] {
            let mut rep = w.store(cap);
            for f in o {
                offer(&mut rep, f);
            }
            let early = rep.clone(); // as it stands before any re-request
            anti_entropy(&mut rep, &w, &facts);
            assert_eq!(to_st(&w, &rep.snapshot(&w.key_id)), want, "buffer {cap}");
            // A fresh replica that syncs from the early receiver is never in a state the rule would not reach, and one that
            // syncs from the completed receiver ends where it does.
            let mut fresh = w.store(usize::MAX);
            fresh.sync_from(&early);
            let st = to_st(&w, &fresh.snapshot(&w.key_id));
            assert!(st.stored.is_subset(&want.stored));
            fresh.sync_from(&rep);
            assert_eq!(to_st(&w, &fresh.snapshot(&w.key_id)), want, "buffer {cap}");
        }
    }
}

#[test]
fn a_peer_that_never_saw_the_rotation_cannot_pull_a_stale_chain_over_the_floor() {
    let w = World::new();
    let w1 = w.list("W1h2", 1, "ab").mk();
    let w2 = w.list("W2h2", 2, "ab").mk();
    let a1 = w.rec("h2a1", "a", 1, 1, &[]).mk();
    let a2 = w.rec("h2a2", "a", 2, 2, &[&a1]).mk();
    let b2 = w.rec("h2b2", "b", 1, 1, &[&a1]).mk();
    let b3 = w.rec("h2b3", "b", 1, 2, &[&b2]).mk();
    let b4 = w.rec("h2b4", "b", 1, 3, &[&b3]).mk();
    let (mut me, mut peer) = (w.store(usize::MAX), w.store(usize::MAX));
    for f in [&w1, &w2, &a1, &a2] {
        offer(&mut me, f);
    }
    for f in [&w1, &a1, &b2, &b3, &b4] {
        offer(&mut peer, f);
    }
    assert_eq!(peer.head(&w.key_id).unwrap().record_hash, b4.rec().hash);
    me.sync_from(&peer);
    let want = {
        let mut s = w.store(usize::MAX);
        for f in [&w1, &w2, &a1, &a2, &b2, &b3, &b4] {
            offer(&mut s, f);
        }
        s.snapshot(&w.key_id)
    };
    assert_eq!(me.snapshot(&w.key_id), want);
    // The current record is the head; the longer stale chain is only a conflict, and every record is stored.
    assert_eq!(me.head(&w.key_id).unwrap().record_hash, a2.rec().hash);
    assert_eq!(me.conflicts(&w.key_id), vec![b4.rec().hash]);
    assert_eq!(me.stored(&w.key_id).count(), 5);
}

#[test]
fn two_replicas_that_saw_a_rotation_at_different_times_agree() {
    let w = World::new();
    let w1 = w.list("W1h3", 1, "a").mk();
    let w2 = w.list("W2h3", 2, "a").mk();
    let r1 = w.rec("h3r1", "a", 1, 1, &[]).mk();
    let r2 = w.rec("h3r2", "a", 1, 2, &[&r1]).mk();
    let r3 = w.rec("h3r3", "a", 1, 3, &[&r2]).mk();
    let (mut s1, mut s2) = (w.store(usize::MAX), w.store(usize::MAX));
    for f in [&w1, &r1, &r2, &r3, &w2] {
        offer(&mut s1, f);
    }
    for f in [&w1, &r1, &w2, &r2, &r3] {
        offer(&mut s2, f);
    }
    let mut reps = [s1, s2];
    full_exchange(&w, &mut reps);
    assert_eq!(reps[0].snapshot(&w.key_id), reps[1].snapshot(&w.key_id));
    assert_eq!(reps[0].head(&w.key_id).unwrap().record_hash, r3.rec().hash);
    assert_eq!(reps[0].floor(), Some(2));
}

#[test]
fn a_settlement_reaches_a_replica_that_never_saw_the_fork() {
    let w = World::new();
    let w1 = w.list("W1m3", 1, "ab").mk();
    let a1 = w.rec("m3a1", "a", 1, 1, &[]).mk();
    let a2 = w.rec("m3a2", "a", 1, 2, &[&a1]).mk();
    let b2 = w.rec("m3b2", "b", 1, 1, &[&a1]).mk();
    let (mut a, mut b, mut c) = (
        w.store(usize::MAX),
        w.store(usize::MAX),
        w.store(usize::MAX),
    );
    for f in [&w1, &a1, &a2] {
        offer(&mut a, f);
        offer(&mut b, f);
    }
    for f in [&w1, &a1, &b2] {
        offer(&mut c, f);
    }
    a.sync_from(&c);
    assert!(
        a.conflicts(&w.key_id).len() == 1
            || a.head(&w.key_id).unwrap().record_hash == b2.rec().hash
    );
    let chosen = a.conflicts(&w.key_id);
    let m = a
        .resolve_conflict(&w.wk("a"), w.key_id, &chosen, &w.block(1, "settled"))
        .unwrap();
    assert_eq!(a.head(&w.key_id).unwrap().record_hash, m.record_hash());
    assert!(a.conflicts(&w.key_id).is_empty());
    let mut reps = [a, b];
    full_exchange(&w, &mut reps);
    assert_eq!(reps[0].snapshot(&w.key_id), reps[1].snapshot(&w.key_id));
    assert!(reps[1].conflicts(&w.key_id).is_empty());
    assert!(
        reps[1].record(&w.key_id, &b2.rec().hash).is_some(),
        "the settled fork was replicated too"
    );
}

/// Every assignment of each fact to one of three replicas (or a seeded sample of them), three partial sync schedules, then
/// a full exchange: every replica ends at the reference state of the union, and no state on the way stores a record the
/// rule would not admit.
fn relay(w: &World, id: &str, assignments: Option<usize>) -> u64 {
    let sc = scenarios::all(w)
        .into_iter()
        .chain(scenarios::extra(w))
        .find(|s| s.id == id)
        .unwrap();
    let u = Universe::new(w, &sc);
    let want = u.reference(u.all_mask());
    let n = u.facts.len();
    let schedules: [&[(usize, usize)]; 3] = [
        &[(1, 0), (2, 1), (0, 2)],
        &[(0, 1), (0, 2), (2, 0)],
        &[(2, 0), (1, 2)],
    ];
    let total = 3usize.pow(n as u32);
    let mut rng = Rng(3);
    let picks: Vec<usize> = match assignments {
        None => (0..total).collect(),
        Some(k) => (0..k).map(|_| rng.below(total)).collect(),
    };
    let mut runs = 0;
    for a in picks {
        for sched in schedules {
            let mut reps = [
                w.store(usize::MAX),
                w.store(usize::MAX),
                w.store(usize::MAX),
            ];
            let mut x = a;
            for f in &u.facts {
                offer(&mut reps[x % 3], f);
                x /= 3;
            }
            for &(dst, src) in sched {
                let peer = reps[src].clone();
                reps[dst].sync_from(&peer);
                let st = u.state(&reps[dst]);
                assert!(
                    st.stored.is_subset(&want.stored)
                        || sc.facts.iter().any(|f| matches!(&**f, Fact::Revoke(_))),
                    "{id}: a relay stored a record the rule does not admit"
                );
                let held = u.held_mask(&reps[dst]);
                assert_eq!(
                    st,
                    u.reference(held),
                    "{id}: a relay's state is not a function of what it holds"
                );
            }
            full_exchange(w, &mut reps);
            for (k, r) in reps.iter().enumerate() {
                assert_eq!(
                    u.state(r),
                    want,
                    "{id}: relay {a} {sched:?}: replica {k} ends differently"
                );
            }
            runs += 1;
        }
    }
    runs
}

#[test]
fn relays_between_three_replicas_end_at_the_state_of_the_union() {
    let w = World::new();
    let full = super::exhaustive::thorough();
    let pick = |n| if full { None } else { Some(n) };
    let e10b = relay(&w, "E10b", pick(150));
    let s7 = relay(&w, "S7", pick(40));
    let s11 = relay(&w, "S11", pick(40));
    let x11 = relay(&w, "X11", pick(60));
    eprintln!(
        "relay runs: E10b {e10b}, S7 {s7}, S11 {s11}, X11 {x11} ({})",
        if full {
            "every assignment"
        } else {
            "seeded samples"
        }
    );
}

fn fact_of_record(
    name: &str,
    update: crate::d1::mutable::CasUpdate,
    block: &crate::d1::block::D1Block,
) -> F {
    let bytes = block.to_canonical_bytes();
    let address = *blake3::hash(&bytes).as_bytes();
    assert_eq!(address, update.target_block_hash);
    let hash = update.record_hash();
    Rc::new(Fact::Rec(RecFact {
        name: name.to_string(),
        update,
        hash,
        sig_ok: true,
        companion: Some((address, bytes, block.tag, block.epoch_id)),
        detached: false,
    }))
}

/// A seeded random run of honest writers (one home replica each), one misbehaving writer, partial syncs, settling of
/// conflicts, one rotation and re-delivery of anything. Every state is checked against the properties and the reference;
/// at the end every replica holds the state of everything made.
fn fuzz(w: &World, cases: u64, seed: u64) -> (u64, u64) {
    let mut rng = Rng(seed);
    let reference = Reference::new(w);
    let (mut cases_run, mut records) = (0, 0);
    for case in 0..cases {
        let tag = format!("z{case}_");
        let honest = ["a", "b", "c"];
        let w1 = w
            .list_of(&format!("{tag}W1"), 1, &["a", "b", "c", "m"])
            .mk();
        let mut reps: Vec<CasMutableStore> = (0..3)
            .map(|_| w.store([usize::MAX, 0, 2][rng.below(3)]))
            .collect();
        for r in reps.iter_mut() {
            offer(r, &w1);
        }
        let mut made: Vec<F> = vec![w1];
        let (mut rotated, mut n, mut top_epoch) = (false, 0u64, 1u64);
        for step in 0..(6 + rng.below(17)) {
            n += 1;
            let name = format!("{tag}{n}");
            let op = rng.below(100);
            if op < 30 {
                // An honest write on the writer's home replica.
                let who = rng.below(3);
                let floor = reps[who].floor().unwrap();
                let block = w.block(floor, &name);
                if let Ok(u) = reps[who].write(&w.wk(honest[who]), w.key_id, &block) {
                    assert_eq!(
                        reps[who].head(&w.key_id).unwrap().record_hash,
                        u.record_hash(),
                        "the new record is the head"
                    );
                    made.push(fact_of_record(&name, u, &block));
                }
            } else if op < 38 {
                // An honest settlement.
                let who = rng.below(3);
                let cs = reps[who].conflicts(&w.key_id);
                if !cs.is_empty() {
                    let k = 1 + rng.below(cs.len().min(3));
                    let mut chosen = cs.clone();
                    rng.shuffle(&mut chosen);
                    chosen.truncate(k);
                    let floor = reps[who].floor().unwrap();
                    let block = w.block(floor, &name);
                    if let Ok(u) =
                        reps[who].resolve_conflict(&w.wk(honest[who]), w.key_id, &chosen, &block)
                    {
                        assert_eq!(
                            reps[who].head(&w.key_id).unwrap().record_hash,
                            u.record_hash(),
                            "the merge is the head"
                        );
                        assert!(chosen
                            .iter()
                            .all(|c| !reps[who].conflicts(&w.key_id).contains(c)));
                        made.push(fact_of_record(&name, u, &block));
                    }
                }
            } else if op < 62 {
                // The misbehaving writer.
                let pool: Vec<F> = made
                    .iter()
                    .filter(|f| matches!(&***f, Fact::Rec(_)))
                    .cloned()
                    .collect();
                let mut ps: Vec<F> = Vec::new();
                for _ in 0..rng.below(3) {
                    if !pool.is_empty() {
                        let p = pool[rng.below(pool.len())].clone();
                        if !ps.iter().any(|q| q.rec().hash == p.rec().hash) {
                            ps.push(p);
                        }
                    }
                }
                let mut ep = 1 + rng.below(top_epoch as usize) as u64;
                if !ps.is_empty() && rng.below(100) < 80 {
                    ep = ep.max(ps.iter().map(|p| p.rec().update.epoch).max().unwrap());
                }
                let mut rev = 1 + ps.iter().map(|p| p.rec().update.rev).max().unwrap_or(0);
                if rng.below(100) < 10 {
                    rev = if rng.below(2) == 0 {
                        rev.saturating_sub(1).max(1)
                    } else {
                        rev + 1
                    };
                }
                let refs: Vec<&F> = ps.iter().collect();
                let mut spec = w
                    .rec(&name, "m", ep, 1 + rng.below(3) as u64, &refs)
                    .rev(rev);
                if rng.below(100) < 5 {
                    spec = spec.bad_sig();
                }
                let r = spec.mk();
                made.push(r.clone());
                let i = rng.below(3);
                offer(&mut reps[i], &r);
            } else if op < 88 {
                let (i, j) = (rng.below(3), (rng.below(2) + 1) % 3);
                let j = if i == j { (j + 1) % 3 } else { j };
                let peer = reps[j].clone();
                reps[i].sync_from(&peer);
            } else if op < 93 && !rotated {
                rotated = true;
                top_epoch += 1;
                let i = rng.below(3);
                let floor = reps[i].floor().unwrap();
                let drop = ["m", "c"][rng.below(2)];
                let keep: Vec<String> = reps[i]
                    .writers_at(floor)
                    .unwrap()
                    .iter()
                    .map(|p| w.writer_name(p))
                    .filter(|x| x != drop)
                    .collect();
                let refs: Vec<&str> = keep.iter().map(|s| s.as_str()).collect();
                let l = w.list_of(&format!("{tag}W2"), floor + 1, &refs).mk();
                made.push(l.clone());
                offer(&mut reps[i], &l);
            } else if !made.is_empty() {
                let f = made[rng.below(made.len())].clone();
                let i = rng.below(3);
                offer(&mut reps[i], &f);
            }
            let refs: Vec<&Fact> = made.iter().map(|f| &**f).collect();
            let now = reference.state(&refs);
            for r in &reps {
                let st = to_st(w, &r.snapshot(&w.key_id));
                if let Err(e) = reference.properties(&made, &st) {
                    panic!("fuzz {case} step {step}: {e}");
                }
                assert!(
                    st.stored.is_subset(&now.stored),
                    "fuzz {case}: a replica stores a record the rule does not admit"
                );
            }
        }
        // The author of a record keeps it and offers it again; the guarantee covers records someone holds.
        for f in &made {
            offer(&mut reps[0], f);
        }
        anti_entropy(&mut reps[0], w, &made);
        full_exchange(w, &mut reps);
        let refs: Vec<&Fact> = made.iter().map(|f| &**f).collect();
        let want = reference.state(&refs);
        for (k, r) in reps.iter().enumerate() {
            assert_eq!(
                to_st(w, &r.snapshot(&w.key_id)),
                want,
                "fuzz {case}: replica {k} ends differently"
            );
        }
        let honest_keys: Vec<[u8; 32]> = honest.iter().map(|h| w.writer_pub(h)).collect();
        assert!(
            want.banned.iter().all(|b| !honest_keys.contains(b)),
            "fuzz {case}: an honest writer was banned"
        );
        cases_run += 1;
        records += made
            .iter()
            .filter(|f| matches!(&***f, Fact::Rec(_)))
            .count() as u64;
    }
    (cases_run, records)
}

#[test]
fn a_seeded_fuzz_of_writers_syncs_settlements_and_a_rotation_converges() {
    let w = World::new();
    let (cases, records) = fuzz(
        &w,
        if super::exhaustive::thorough() {
            3000
        } else {
            300
        },
        20261220,
    );
    eprintln!("fuzz: {cases} cases, {records} records");
}
