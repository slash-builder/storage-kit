//! A slow, direct statement of the rule on abstract facts, written to be read against the description rather than to be
//! fast: the oracle every replica's state is compared with, and the properties every state must have.
//!
//! It shares no code with the store. It never mutates anything: given a set of facts it computes the stored set, the
//! floor, the head, the conflicts and the rest from scratch.

use super::support::{Fact, World, F};
use crate::d1::head::{HeadStatus, Limits, Snapshot};
use crate::d1::keys::PartitionTag;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct St {
    pub stored: BTreeSet<[u8; 32]>,
    /// Names of the steward facts held.
    pub steward: BTreeSet<String>,
    pub floor: u64,
    pub head: Option<[u8; 32]>,
    pub conflicts: BTreeSet<[u8; 32]>,
    pub status: HeadStatus,
    pub banned: BTreeSet<[u8; 32]>,
    pub orphans: BTreeSet<[u8; 32]>,
    pub fault: bool,
}

/// What a replica's snapshot says, in the reference's terms (steward facts by scenario name; the setup certificate that
/// every replica holds is not a fact of any scenario).
pub fn to_st(w: &World, s: &Snapshot) -> St {
    let setup = [&b"C"[..], &w.signer("C0").cert().to_bytes()].concat();
    St {
        stored: s.stored.clone(),
        steward: s
            .steward_facts
            .iter()
            .filter(|b| **b != setup)
            .map(|b| w.steward_fact_name(b))
            .collect(),
        floor: s.floor,
        head: s.head,
        conflicts: s.conflicts.clone(),
        status: s.status,
        banned: s.banned.clone(),
        orphans: s.orphans.clone(),
        fault: s.steward_fault,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum V {
    Ok,
    Wait,
    Bad,
}

pub struct Reference<'a> {
    pub w: &'a World,
    pub limits: Limits,
}

type Writers = BTreeMap<u64, BTreeSet<[u8; 32]>>;

struct Ctx {
    writers: Writers,
    /// address -> (tag, epoch) of the blocks held as facts of their own whose bytes hash to the address.
    blocks: BTreeMap<[u8; 32], (PartitionTag, u64)>,
}

impl<'a> Reference<'a> {
    pub fn new(w: &'a World) -> Self {
        Reference {
            w,
            limits: w.limits,
        }
    }

    /// A list is well formed: for this realm and partition, an epoch of at least 1, within the size limit, in order.
    fn list_formed(&self, l: &super::support::ListFact) -> bool {
        l.list.realm_id == self.w.realm_id
            && l.list.tag == self.w.tag
            && l.list.epoch >= 1
            && l.list.writers.len() <= self.limits.max_writers
            && l.list.writers.windows(2).all(|p| p[0] < p[1])
    }

    /// A certificate with this serial is held: the setup certificate, or one of the facts.
    fn cert_held(&self, facts: &[&Fact], serial: u32) -> bool {
        serial == self.w.serial("C0")
            || facts
                .iter()
                .any(|f| matches!(f, Fact::Cert(c) if c.sig_ok && c.serial == serial))
    }

    /// Steward facts that pass ingest, by name. A list passes when it is well formed and either its signature verifies or
    /// its certificate is not held (it cannot be checked yet, so it is held under its full bytes); a list whose certificate
    /// is held and whose signature fails is refused.
    fn meta<'f>(&self, facts: &'f [&'f Fact]) -> Vec<&'f Fact> {
        facts
            .iter()
            .copied()
            .filter(|f| match f {
                Fact::List(l) => {
                    self.list_formed(l)
                        && (l.sig_ok || !self.cert_held(facts, l.list.steward_cert_serial))
                }
                Fact::Cert(c) => c.sig_ok && c.name != "C0",
                Fact::Revoke(r) => r.sig_ok,
                _ => false,
            })
            .collect()
    }

    fn writers(&self, meta: &[&Fact]) -> Writers {
        let mut certs: BTreeSet<u32> = BTreeSet::from([self.w.serial("C0")]);
        let mut revoked: BTreeSet<u32> = BTreeSet::new();
        for f in meta {
            match f {
                Fact::Cert(c) => {
                    certs.insert(c.serial);
                }
                Fact::Revoke(r) => {
                    revoked.insert(r.serial);
                }
                _ => {}
            }
        }
        let mut all: Writers = BTreeMap::new();
        for f in meta {
            if let Fact::List(l) = f {
                let s = l.list.steward_cert_serial;
                if l.sig_ok && certs.contains(&s) && !revoked.contains(&s) {
                    all.entry(l.list.epoch)
                        .or_default()
                        .extend(l.list.writers.iter().copied());
                }
            }
        }
        // The chain: a list for epoch e counts only when epoch e - 1 has one.
        let mut top = 0;
        while all.contains_key(&(top + 1)) {
            top += 1;
        }
        all.into_iter().filter(|(e, _)| *e <= top).collect()
    }

    fn removed(w: &Writers) -> BTreeSet<[u8; 32]> {
        let (mut out, mut seen) = (BTreeSet::new(), BTreeSet::new());
        for set in w.values() {
            for x in &seen {
                if !set.contains(x) {
                    out.insert(*x);
                }
            }
            seen.extend(set.iter().copied());
        }
        out
    }

    fn check(
        &self,
        c: &Ctx,
        r: &super::support::RecFact,
        s: &BTreeMap<[u8; 32], &super::support::RecFact>,
    ) -> V {
        let u = &r.update;
        if !r.sig_ok || u.tag != self.w.tag {
            return V::Bad;
        }
        if u.parents.len() > 16
            || u.epoch < 1
            || u.rev < 1
            || u.wseq < 1
            || !u.parents.windows(2).all(|p| p[0] < p[1])
        {
            return V::Bad;
        }
        if let Some((_, _, tag, epoch)) = &r.companion {
            if *tag != u.tag || *epoch != u.epoch {
                return V::Bad;
            }
        }
        if !c
            .writers
            .get(&u.epoch)
            .is_some_and(|set| set.contains(&u.writer_pub))
        {
            return V::Wait;
        }
        if r.detached {
            match c.blocks.get(&u.target_block_hash) {
                None => return V::Wait,
                Some((tag, epoch)) => {
                    if *tag != u.tag || *epoch != u.epoch {
                        return V::Bad;
                    }
                }
            }
        }
        if u.parents.iter().any(|p| !s.contains_key(p)) {
            return V::Wait;
        }
        let ps: Vec<&super::support::RecFact> = u.parents.iter().map(|p| s[p]).collect();
        let want = 1 + ps.iter().map(|p| p.update.rev).max().unwrap_or(0);
        if u.rev != want {
            return V::Bad;
        }
        if ps.iter().any(|p| u.epoch < p.update.epoch) {
            return V::Bad;
        }
        let own: Vec<&&super::support::RecFact> = ps
            .iter()
            .filter(|p| p.update.writer_pub == u.writer_pub)
            .collect();
        let chain_ok = if u.wseq == 1 {
            own.is_empty()
        } else {
            own.iter().any(|p| p.update.wseq == u.wseq - 1)
        };
        if !chain_ok {
            return V::Bad;
        }
        V::Ok
    }

    fn admitted<'f>(
        &self,
        c: &Ctx,
        recs: &[&'f super::support::RecFact],
    ) -> BTreeMap<[u8; 32], &'f super::support::RecFact> {
        let mut s: BTreeMap<[u8; 32], &super::support::RecFact> = BTreeMap::new();
        loop {
            let mut grew = false;
            for r in recs {
                if !s.contains_key(&r.hash) && self.check(c, r, &s) == V::Ok {
                    s.insert(r.hash, r);
                    grew = true;
                }
            }
            if !grew {
                return s;
            }
        }
    }

    fn ancestors(
        s: &BTreeMap<[u8; 32], &super::support::RecFact>,
        h: &[u8; 32],
        out: &mut BTreeSet<[u8; 32]>,
    ) {
        for p in &s[h].update.parents {
            if out.insert(*p) {
                Self::ancestors(s, p, out);
            }
        }
    }

    fn banned(&self, s: &BTreeMap<[u8; 32], &super::support::RecFact>) -> BTreeSet<[u8; 32]> {
        let mut by: BTreeMap<[u8; 32], (u64, BTreeSet<u64>)> = BTreeMap::new();
        for r in s.values() {
            let e = by.entry(r.update.writer_pub).or_default();
            e.0 += 1;
            e.1.insert(r.update.wseq);
        }
        by.into_iter()
            .filter(|(_, (n, seqs))| *n - seqs.len() as u64 > self.limits.fork_limit)
            .map(|(k, _)| k)
            .collect()
    }

    /// The state of a replica that holds exactly `facts` (in any order, any number of times).
    pub fn state(&self, facts: &[&Fact]) -> St {
        let meta = self.meta(facts);
        let writers = self.writers(&meta);
        let blocks = facts
            .iter()
            .filter_map(|f| match f {
                Fact::Block(b) if b.ok => Some((b.address, (b.tag, b.epoch))),
                _ => None,
            })
            .collect();
        let c = Ctx { writers, blocks };
        let recs: Vec<&super::support::RecFact> = facts
            .iter()
            .filter_map(|f| match f {
                Fact::Rec(r) => Some(r),
                _ => None,
            })
            .collect();
        let s = self.admitted(&c, &recs);
        let floor = c.writers.keys().max().copied().unwrap_or(0);
        let removed = Self::removed(&c.writers);
        let wf: BTreeSet<[u8; 32]> = c
            .writers
            .get(&floor)
            .map(|x| x.difference(&removed).copied().collect())
            .unwrap_or_default();
        let banned = self.banned(&s);
        let tier = |r: &super::support::RecFact| -> u8 {
            if !wf.contains(&r.update.writer_pub) || banned.contains(&r.update.writer_pub) {
                0
            } else if r.update.epoch == floor {
                2
            } else {
                1
            }
        };
        let g: Vec<&&super::support::RecFact> = s.values().filter(|r| tier(r) > 0).collect();
        let mut covered = BTreeSet::new();
        for r in &g {
            Self::ancestors(&s, &r.hash, &mut covered);
        }
        let cands: Vec<&&&super::support::RecFact> =
            g.iter().filter(|r| !covered.contains(&r.hash)).collect();
        let head = cands
            .iter()
            .min_by_key(|r| {
                (
                    std::cmp::Reverse(tier(r)),
                    std::cmp::Reverse(r.update.rev),
                    r.hash,
                )
            })
            .map(|r| r.hash);
        let mut every = BTreeSet::new();
        for r in s.values() {
            Self::ancestors(&s, &r.hash, &mut every);
        }
        let orphans = s
            .keys()
            .filter(|h| !every.contains(*h) && tier(s[*h]) == 0)
            .copied()
            .collect();
        let status = match head {
            None => HeadStatus::None,
            Some(h) if tier(s[&h]) == 2 => HeadStatus::Current,
            Some(_) => HeadStatus::BelowFloor,
        };
        St {
            stored: s.keys().copied().collect(),
            steward: meta
                .iter()
                .map(|f| self.w.steward_fact_name(&f.steward_id()))
                .collect(),
            floor,
            head,
            conflicts: cands
                .iter()
                .map(|r| r.hash)
                .filter(|h| Some(*h) != head)
                .collect(),
            status,
            banned,
            orphans,
            fault: c
                .writers
                .values()
                .any(|x| x.len() > self.limits.max_writers),
        }
    }

    /// The properties every state must have (the stored set closed and valid, the head the best candidate, the bound on
    /// candidates, nothing eligible hidden, and so on), judged with the definitions above, not with the store's code.
    /// `facts` is every fact of the universe; `st` is a replica's state in it. Returns the first violation.
    pub fn properties(&self, facts: &[F], st: &St) -> Result<(), String> {
        let by_name: BTreeMap<String, &Fact> = facts
            .iter()
            .filter(|f| !matches!(&***f, Fact::Rec(_) | Fact::Block(_)))
            .map(|f| (self.w.steward_fact_name(&f.steward_id()), &**f))
            .collect();
        let by_hash: BTreeMap<[u8; 32], &super::support::RecFact> = facts
            .iter()
            .filter_map(|f| match &**f {
                Fact::Rec(r) => Some((r.hash, r)),
                _ => None,
            })
            .collect();
        // P0: every steward fact held passes ingest.
        let held: Vec<&Fact> = st.steward.iter().map(|n| by_name[n]).collect();
        if self.meta(&held).len() != held.len() {
            return Err("P0 a steward fact that fails ingest is held".into());
        }
        let writers = self.writers(&held);
        let floor = writers.keys().max().copied().unwrap_or(0);
        let blocks = facts
            .iter()
            .filter_map(|f| match &**f {
                Fact::Block(b) if b.ok => Some((b.address, (b.tag, b.epoch))),
                _ => None,
            })
            .collect();
        let c = Ctx { writers, blocks };
        let s: BTreeMap<[u8; 32], &super::support::RecFact> =
            st.stored.iter().map(|h| (*h, by_hash[h])).collect();
        // P1: closed and valid, and the floor is the top of the chain.
        for r in s.values() {
            if self.check(&c, r, &s) != V::Ok {
                return Err(format!(
                    "P1 stored record {} is not valid and closed",
                    r.name
                ));
            }
        }
        if st.floor != floor {
            return Err(format!(
                "P1 floor {} is not the top of the chain {floor}",
                st.floor
            ));
        }
        if st.fault
            != c.writers
                .values()
                .any(|x| x.len() > self.limits.max_writers)
        {
            return Err("P9 the steward fault flag is wrong".into());
        }
        let removed = Self::removed(&c.writers);
        let wf: BTreeSet<[u8; 32]> = c
            .writers
            .get(&floor)
            .map(|x| x.difference(&removed).copied().collect())
            .unwrap_or_default();
        let banned = self.banned(&s);
        if st.banned != banned {
            return Err("P6 banned is not the writers over the fork limit".into());
        }
        let tier = |r: &super::support::RecFact| -> u8 {
            if !wf.contains(&r.update.writer_pub) || banned.contains(&r.update.writer_pub) {
                0
            } else if r.update.epoch == floor {
                2
            } else {
                1
            }
        };
        let mut cands: BTreeSet<[u8; 32]> = st.conflicts.clone();
        cands.extend(st.head);
        if st.head.is_some_and(|h| st.conflicts.contains(&h)) {
            return Err("P2 the head is listed as a conflict".into());
        }
        for h in &cands {
            if !s.contains_key(h) || tier(s[h]) == 0 {
                return Err("P5 a head or conflict is not eligible".into());
            }
        }
        for a in &cands {
            for b in &cands {
                let mut anc = BTreeSet::new();
                Self::ancestors(&s, b, &mut anc);
                if a != b && anc.contains(a) {
                    return Err("P3 a candidate is an ancestor of another".into());
                }
            }
        }
        let g: Vec<&&super::support::RecFact> = s.values().filter(|r| tier(r) > 0).collect();
        if !g.is_empty() && st.head.is_none() {
            return Err("P2 an eligible record exists but there is no head".into());
        }
        let mut covered = BTreeSet::new();
        for r in &g {
            Self::ancestors(&s, &r.hash, &mut covered);
        }
        let maxima: BTreeSet<[u8; 32]> = g
            .iter()
            .map(|r| r.hash)
            .filter(|h| !covered.contains(h))
            .collect();
        if maxima != cands {
            return Err("P3 the candidates are not the maxima of the eligible records".into());
        }
        if s.values().any(|r| tier(r) == 2) && st.head.map(|h| tier(s[&h])) != Some(2) {
            return Err("P4 a current record exists but the head is not current".into());
        }
        if let Some(h) = st.head {
            let best = cands
                .iter()
                .min_by_key(|x| {
                    (
                        std::cmp::Reverse(tier(s[*x])),
                        std::cmp::Reverse(s[*x].update.rev),
                        **x,
                    )
                })
                .unwrap();
            if *best != h {
                return Err("P8 the head is not the best candidate".into());
            }
        }
        // P6: the number of candidates is bounded by the writers' fork counts.
        let mut counts: BTreeMap<[u8; 32], (u64, BTreeSet<u64>)> = BTreeMap::new();
        for r in s.values() {
            let e = counts.entry(r.update.writer_pub).or_default();
            e.0 += 1;
            e.1.insert(r.update.wseq);
        }
        let bound: u64 = wf
            .iter()
            .filter(|w| !banned.contains(*w))
            .filter_map(|w| counts.get(w))
            .map(|(n, seqs)| n - seqs.len() as u64 + 1)
            .sum();
        if cands.len() as u64 > bound
            || cands.len() as u64 > wf.len() as u64 * (self.limits.fork_limit + 1)
        {
            return Err(format!("P6 {} candidates exceed the bound", cands.len()));
        }
        // P7: nothing disappears from view: a frontier record is a candidate or an orphan.
        let mut every = BTreeSet::new();
        for r in s.values() {
            Self::ancestors(&s, &r.hash, &mut every);
        }
        for h in s.keys().filter(|h| !every.contains(*h)) {
            if !cands.contains(h) && !st.orphans.contains(h) {
                return Err("P7 a frontier record is neither a candidate nor an orphan".into());
            }
        }
        Ok(())
    }
}
