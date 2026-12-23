//! The steward's side of the rule: how writer lists are issued, so that the lists the rule reads keep a partition's writers
//! complete and current across enrolment, removal, restore, re-enrolment and a rebuilt steward.
//!
//! A small steward is written here, in the test, in the way the registration protocol describes it: it records every key it
//! lists in a roster before it signs the list, never lists a key twice, hands out a new key generation whenever a device
//! restores, is banned or rejoins, and removes every key of a device (all generations, in every partition) in one step. A
//! harness drives it with devices that derive their writer keys from their own roots, one replica per partition, and checks
//! after every step what the rule guarantees: no list over the limit, no key listed that the roster lacks, no removed key
//! listed again, no honest device banned, a device that has just been given a key can write and its write is the head, and
//! nothing signed with any key derivable from a removed device's root is a head or a conflict.

use super::exhaustive::Rng;
use super::support::{World, SCALED};
use crate::d1::block::D1Block;
use crate::d1::cert::StewardSigner;
use crate::d1::head::{ApplyOutcome, CasMutableStore, HeadStatus};
use crate::d1::keys::{DeviceRoot, PartitionTag};
use crate::d1::mutable::CasUpdate;
use crate::d1::writer::{derive_writer_key, WriterKey};
use crate::d1::writer_list::WriterList;
use std::collections::{BTreeMap, BTreeSet};

const TAGS: usize = 3;
const MAX_WRITERS: usize = 4;

#[derive(Clone)]
struct Dev {
    revoked: bool,
    may_write: BTreeSet<usize>,
    keys: BTreeMap<usize, Vec<(u32, [u8; 32], u64)>>,
}

/// What the steward keeps (and persists in the sealed stewardship partition, before it signs any list).
#[derive(Clone)]
struct Roster {
    devs: BTreeMap<String, Dev>,
    ever_listed: BTreeSet<[u8; 32]>,
    gen: BTreeMap<(String, usize), u32>,
    cur: Vec<BTreeSet<[u8; 32]>>,
    floor: Vec<u64>,
    retire: Vec<BTreeSet<[u8; 32]>>,
}

/// Ways a steward can be wrong, each of which the scripts below must notice (a steward that is wrong in the way named is
/// run through every script and one of them must fail).
#[derive(Clone, Copy, Default, Debug)]
struct Quirks {
    /// Skip recording a listed key in the roster (a steward that breaks the record-before-list rule).
    skip_roster_record: bool,
    /// A restore does not move the device to a new key generation.
    no_restore_bump: bool,
    /// A device's root is derived from its name, so a re-enrolled device gets the same keys back.
    root_from_name: bool,
    /// A key is listed without checking that the device may write in the partition.
    no_write_access_check: bool,
    /// A rotation that would leave the list empty issues nothing.
    no_empty_list: bool,
    /// A registration is accepted even when the partition is full.
    no_room_check: bool,
    /// A steward rebuilt from what it persisted has lost its roster.
    roster_not_persisted: bool,
    /// Rejoining a partition does not move the device to a new key generation.
    no_rejoin_bump: bool,
}

struct Steward<'w> {
    w: &'w World,
    signer: &'w StewardSigner,
    tags: Vec<PartitionTag>,
    r: Roster,
    out: Vec<(usize, WriterList)>,
    quirks: Quirks,
}

impl<'w> Steward<'w> {
    fn new(w: &'w World, tags: Vec<PartitionTag>) -> Self {
        let n = tags.len();
        let mut s = Steward {
            w,
            signer: w.signer("C0"),
            tags,
            r: Roster {
                devs: BTreeMap::new(),
                ever_listed: BTreeSet::new(),
                gen: BTreeMap::new(),
                cur: vec![BTreeSet::new(); n],
                floor: vec![1; n],
                retire: vec![BTreeSet::new(); n],
            },
            out: Vec::new(),
            quirks: Quirks::default(),
        };
        for t in 0..n {
            s.emit(t); // partition creation: an empty list at epoch 1
        }
        s
    }

    /// A steward rebuilt from what it persisted.
    fn rebuilt(&self) -> Steward<'w> {
        Steward {
            w: self.w,
            signer: self.signer,
            tags: self.tags.clone(),
            r: if self.quirks.roster_not_persisted {
                Roster {
                    devs: BTreeMap::new(),
                    gen: BTreeMap::new(),
                    ..self.r.clone()
                }
            } else {
                self.r.clone()
            },
            out: Vec::new(),
            quirks: self.quirks,
        }
    }

    fn emit(&mut self, t: usize) {
        let keys: Vec<[u8; 32]> = self.r.cur[t].iter().copied().collect();
        let list = WriterList::issue(
            self.signer,
            &self.w.realm_id,
            &self.tags[t],
            self.r.floor[t],
            &keys,
        )
        .unwrap();
        self.out.push((t, list));
    }

    fn enrol(&mut self, dev: &str, may_write: &BTreeSet<usize>) {
        self.r.devs.insert(
            dev.to_string(),
            Dev {
                revoked: false,
                may_write: may_write.clone(),
                keys: BTreeMap::new(),
            },
        );
        for t in may_write {
            *self.r.gen.entry((dev.to_string(), *t)).or_default() += 1;
        }
    }

    fn grant_gen(&self, dev: &str, t: usize) -> u32 {
        self.r.gen.get(&(dev.to_string(), t)).copied().unwrap_or(0)
    }

    fn room(&self, t: usize, key: &[u8; 32]) -> bool {
        if self.quirks.no_room_check {
            return true;
        }
        let mut s = self.r.cur[t].clone();
        s.insert(*key);
        s.len() <= MAX_WRITERS
    }

    /// The steward's checks, in the order the registration protocol gives them.
    fn register(
        &mut self,
        dev: &str,
        t: usize,
        gen: u32,
        key: [u8; 32],
    ) -> Result<(), &'static str> {
        let Some(e) = self.r.devs.get(dev) else {
            return Err("not enrolled");
        };
        if e.revoked {
            return Err("revoked");
        }
        if !e.may_write.contains(&t) && !self.quirks.no_write_access_check {
            return Err("no write access to this partition");
        }
        if gen != self.grant_gen(dev, t) {
            return Err("not the current generation");
        }
        if self.r.ever_listed.contains(&key) {
            return Err("key was listed before");
        }
        if !self.room(t, &key) && !self.r.retire[t].is_empty() {
            self.rotate(t, &BTreeSet::new()); // drop retired old-generation keys to make room
        }
        if !self.room(t, &key) {
            return Err("partition full");
        }
        // Roster first (persisted), then the list.
        if !self.quirks.skip_roster_record {
            let epoch = self.r.floor[t];
            self.r
                .devs
                .get_mut(dev)
                .unwrap()
                .keys
                .entry(t)
                .or_default()
                .push((gen, key, epoch));
        }
        self.r.ever_listed.insert(key);
        self.r.cur[t].insert(key);
        self.emit(t);
        Ok(())
    }

    fn keys_of(&self, dev: &str, only: Option<usize>) -> BTreeSet<[u8; 32]> {
        self.r
            .devs
            .get(dev)
            .map(|e| {
                e.keys
                    .iter()
                    .filter(|(t, _)| only.is_none_or(|o| **t == o))
                    .flat_map(|(_, ks)| ks.iter().map(|(_, k, _)| *k))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn rotate(&mut self, t: usize, drop: &BTreeSet<[u8; 32]>) {
        if self.quirks.no_empty_list
            && self.r.cur[t]
                .iter()
                .all(|k| drop.contains(k) || self.r.retire[t].contains(k))
        {
            return;
        }
        self.r.floor[t] += 1;
        let retire = std::mem::take(&mut self.r.retire[t]);
        self.r.cur[t] = self.r.cur[t]
            .iter()
            .filter(|k| !drop.contains(*k) && !retire.contains(*k))
            .copied()
            .collect();
        self.emit(t); // may be empty
    }

    /// One ledger step: every partition where any of the device's keys (all generations) is listed.
    fn revoke(&mut self, dev: &str) {
        if let Some(e) = self.r.devs.get_mut(dev) {
            e.revoked = true;
        }
        let ks = self.keys_of(dev, None);
        for t in 0..self.tags.len() {
            if self.r.cur[t].iter().any(|k| ks.contains(k)) {
                self.rotate(t, &ks);
            }
        }
    }

    /// A new generation: restore, ban, re-listing. The old key retires at the next rotation.
    fn bump(&mut self, dev: &str, t: usize) {
        let old: BTreeSet<[u8; 32]> = self
            .keys_of(dev, Some(t))
            .into_iter()
            .filter(|k| self.r.cur[t].contains(k))
            .collect();
        self.r.retire[t].extend(old);
        *self.r.gen.entry((dev.to_string(), t)).or_default() += 1;
    }

    fn restore(&mut self, dev: &str) {
        if self.quirks.no_restore_bump {
            return;
        }
        let ts: Vec<usize> = self.r.devs[dev].may_write.iter().copied().collect();
        for t in ts {
            self.bump(dev, t);
        }
    }

    fn leave(&mut self, dev: &str, t: usize) {
        self.r.devs.get_mut(dev).unwrap().may_write.remove(&t);
        let ks = self.keys_of(dev, Some(t));
        if self.r.cur[t].iter().any(|k| ks.contains(k)) {
            self.rotate(t, &ks);
        }
    }

    fn rejoin(&mut self, dev: &str, t: usize) {
        self.r.devs.get_mut(dev).unwrap().may_write.insert(t);
        if !self.quirks.no_rejoin_bump {
            self.bump(dev, t);
        }
    }
}

/// What a backup holds of one partition: the key, its newest record (with its hash) and the head at the time.
type Backup = ([u8; 32], Option<(CasUpdate, [u8; 32])>, Option<[u8; 32]>);

struct Device {
    root: DeviceRoot,
    keys: BTreeMap<usize, (u32, [u8; 32])>,
    allowed: BTreeSet<usize>,
    /// What a backup holds per partition: the key, its newest record and the head at the time.
    backup: BTreeMap<usize, Backup>,
}

/// The harness: devices, one replica per partition, and the roots of every device that was removed.
struct Realm<'w> {
    w: &'w World,
    tags: Vec<PartitionTag>,
    st: Steward<'w>,
    reps: Vec<CasMutableStore>,
    devs: BTreeMap<String, Device>,
    removed_roots: Vec<DeviceRoot>,
    exempt: BTreeSet<[u8; 32]>,
    emitted: Vec<Vec<WriterList>>,
    rng: Rng,
    n: u64,
}

fn root_from(rng: &mut Rng) -> DeviceRoot {
    let mut b = [0u8; 32];
    for c in b.chunks_mut(8) {
        c.copy_from_slice(&rng.next().to_be_bytes());
    }
    DeviceRoot::from_bytes(b)
}

fn clone_root(r: &DeviceRoot) -> DeviceRoot {
    DeviceRoot::from_bytes(*r.as_bytes())
}

impl<'w> Realm<'w> {
    fn new(w: &'w World, seed: u64, quirks: Quirks) -> Self {
        let tags: Vec<PartitionTag> = (0..TAGS)
            .map(|i| PartitionTag::from_bytes([0xE0 + i as u8; 16]))
            .collect();
        let reps = tags
            .iter()
            .map(|t| {
                CasMutableStore::with_limits(*t, w.certs(), SCALED)
                    .with_waiting_capacity(usize::MAX)
            })
            .collect();
        let mut st = Steward::new(w, tags.clone());
        st.quirks = quirks;
        let mut r = Realm {
            w,
            st,
            tags,
            reps,
            devs: BTreeMap::new(),
            removed_roots: Vec::new(),
            exempt: BTreeSet::new(),
            emitted: vec![Vec::new(); TAGS],
            rng: Rng(seed | 1),
            n: 0,
        };
        r.flush();
        r
    }

    fn nm(&mut self) -> String {
        self.n += 1;
        format!("rec{}", self.n)
    }

    fn block(&self, t: usize, epoch: u64, label: &str) -> D1Block {
        D1Block::from_canonical_bytes(&self.w.block_bytes(&self.tags[t], epoch, label)).unwrap()
    }

    fn flush(&mut self) {
        for (t, l) in std::mem::take(&mut self.st.out) {
            self.emitted[t].push(l.clone());
            self.reps[t].add_list(&l).unwrap();
        }
        self.check();
    }

    fn key_of(&self, name: &str, t: usize) -> WriterKey {
        let d = &self.devs[name];
        derive_writer_key(&d.root, &self.w.realm_id, &self.tags[t], d.keys[&t].0)
    }

    /// The invariants after every step.
    fn check(&self) {
        let mut roster_keys = BTreeSet::new();
        for dev in self.st.r.devs.keys() {
            roster_keys.extend(self.st.keys_of(dev, None));
        }
        for t in 0..self.tags.len() {
            let mut by_epoch: BTreeMap<u64, BTreeSet<[u8; 32]>> = BTreeMap::new();
            for l in &self.emitted[t] {
                assert!(
                    l.writers.len() <= MAX_WRITERS,
                    "the steward signed a list of {} writers",
                    l.writers.len()
                );
                assert!(
                    l.writers.iter().all(|k| roster_keys.contains(k)),
                    "a list names a key the roster does not record"
                );
                by_epoch
                    .entry(l.epoch)
                    .or_default()
                    .extend(l.writers.iter().copied());
            }
            let (mut seen, mut removed) = (BTreeSet::new(), BTreeSet::new());
            for set in by_epoch.values() {
                assert!(
                    set.is_disjoint(&removed),
                    "a removed key is listed again in partition {t}"
                );
                removed.extend(seen.difference(set).copied());
                seen.extend(set.iter().copied());
            }
            let rep = &self.reps[t];
            assert!(!rep.steward_fault(), "steward fault on partition {t}");
            let banned: BTreeSet<[u8; 32]> = rep
                .banned(&self.w.key_id)
                .difference(&self.exempt)
                .copied()
                .collect();
            assert!(
                banned.is_empty(),
                "an honest device was banned in partition {t}"
            );
            // A replica rebuilt from what this one offers reaches the same state.
            let mut fresh = CasMutableStore::with_limits(self.tags[t], self.w.certs(), SCALED);
            fresh.sync_from(rep);
            assert_eq!(fresh.snapshot(&self.w.key_id), rep.snapshot(&self.w.key_id));
            let snap = rep.snapshot(&self.w.key_id);
            assert!(snap.head.is_none() || !snap.conflicts.contains(&snap.head.unwrap()));
        }
    }

    fn enrol(&mut self, base: &str, allowed: &[usize]) -> String {
        let count = self
            .devs
            .keys()
            .filter(|n| n.split('#').next() == Some(base))
            .count();
        let name = if count == 0 {
            base.to_string()
        } else {
            format!("{base}#{}", count + 1)
        };
        let root = if self.st.quirks.root_from_name {
            DeviceRoot::from_bytes(*blake3::hash(base.as_bytes()).as_bytes())
        } else {
            root_from(&mut self.rng)
        };
        let allowed: BTreeSet<usize> = allowed.iter().copied().collect();
        self.devs.insert(
            name.clone(),
            Device {
                root,
                keys: BTreeMap::new(),
                allowed: allowed.clone(),
                backup: BTreeMap::new(),
            },
        );
        self.st.enrol(&name, &allowed);
        for t in allowed {
            let _ = self.register(&name, t);
        }
        name
    }

    fn register(&mut self, name: &str, t: usize) -> Result<(), &'static str> {
        let gen = self.st.grant_gen(name, t);
        let key = {
            let d = &self.devs[name];
            derive_writer_key(&d.root, &self.w.realm_id, &self.tags[t], gen)
                .public()
                .to_bytes()
        };
        let res = self.st.register(name, t, gen, key);
        if res.is_ok() {
            assert!(
                self.devs[name].allowed.contains(&t),
                "{name} was listed in partition {t} without write access there"
            );
            self.devs.get_mut(name).unwrap().keys.insert(t, (gen, key));
        } else if self.devs[name].keys.get(&t).map(|k| k.1) != Some(key) {
            // An old-generation key is retired: the device must not use it.
            self.devs.get_mut(name).unwrap().keys.remove(&t);
        }
        self.flush();
        res
    }

    fn write(&mut self, name: &str, t: usize) -> CasUpdate {
        assert!(
            self.devs[name].keys.contains_key(&t),
            "{name} holds no listed writer key in partition {t}"
        );
        let wk = self.key_of(name, t);
        let floor = self.reps[t].floor().unwrap();
        let label = self.nm();
        let blk = self.block(t, floor, &label);
        let r = self.reps[t]
            .write(&wk, self.w.key_id, &blk)
            .expect("a device with a listed key can write");
        assert_eq!(
            self.reps[t].head(&self.w.key_id).unwrap().record_hash,
            r.record_hash(),
            "a write by {name} in partition {t} is not the head"
        );
        self.check();
        r
    }

    /// Whatever can be derived from the root of a removed device (every generation from 0 to 8 of its key for each
    /// partition), signed at every epoch where such a key is on a list, is never a head or a conflict, and no such key is on
    /// the list for the floor.
    fn removed_keys_check(&mut self) {
        for t in 0..self.tags.len() {
            let mut probe = self.reps[t].clone();
            let floor = probe.floor().unwrap_or(0);
            let mut keys: Vec<(WriterKey, [u8; 32])> = Vec::new();
            for root in &self.removed_roots {
                for g in 0..=8u32 {
                    let k = derive_writer_key(root, &self.w.realm_id, &self.tags[t], g);
                    let p = k.public().to_bytes();
                    keys.push((k, p));
                }
            }
            let pubs: BTreeSet<[u8; 32]> = keys.iter().map(|(_, p)| *p).collect();
            if let Some(w) = probe.writers_at(floor) {
                assert!(
                    w.is_disjoint(&pubs),
                    "a removed device's key is on the floor list of partition {t}"
                );
            }
            assert!(probe.eligible_writers().is_disjoint(&pubs));
            for (k, p) in &keys {
                for e in 1..=floor {
                    if !probe.writers_at(e).is_some_and(|w| w.contains(p)) {
                        continue;
                    }
                    let own: Option<CasUpdate> = probe
                        .stored(&self.w.key_id)
                        .filter(|r| r.writer_pub == *p && r.epoch <= e)
                        .max_by_key(|r| (r.wseq, std::cmp::Reverse(r.record_hash())))
                        .cloned();
                    let (parents, rev, wseq): (Vec<[u8; 32]>, u64, u64) = match &own {
                        Some(r) => (vec![r.record_hash()], r.rev + 1, r.wseq + 1),
                        None => (vec![], 1, 1),
                    };
                    let blk = D1Block::from_canonical_bytes(&self.w.block_bytes(
                        &self.tags[t],
                        e,
                        &format!("removed-key {e} {rev}"),
                    ))
                    .unwrap();
                    let rec = CasUpdate::sign_as_writer(
                        k,
                        &self.tags[t],
                        self.w.key_id,
                        rev,
                        e,
                        wseq,
                        &parents,
                        blk.content_hash(),
                    )
                    .unwrap();
                    probe.apply_with_block(rec, &blk.to_canonical_bytes());
                }
            }
            let snap = probe.snapshot(&self.w.key_id);
            for h in snap.head.iter().chain(snap.conflicts.iter()) {
                let r = probe.record(&self.w.key_id, h).unwrap();
                assert!(
                    !pubs.contains(&r.writer_pub),
                    "a record signed by a removed device is a head or a conflict in partition {t}"
                );
            }
        }
    }

    fn revoke(&mut self, name: &str) {
        self.st.revoke(name);
        let d = self.devs.get_mut(name).unwrap();
        self.removed_roots.push(clone_root(&d.root));
        d.keys.clear();
        self.flush();
        self.removed_keys_check();
    }

    fn backup(&mut self, name: &str) {
        let ts: Vec<usize> = self.devs[name].keys.keys().copied().collect();
        for t in ts {
            let key = self.devs[name].keys[&t].1;
            let rep = &self.reps[t];
            let last = rep
                .stored(&self.w.key_id)
                .filter(|r| r.writer_pub == key)
                .max_by_key(|r| (r.wseq, std::cmp::Reverse(r.record_hash())))
                .map(|r| (r.clone(), r.record_hash()));
            let head = rep.head(&self.w.key_id).map(|h| h.record_hash);
            self.devs
                .get_mut(name)
                .unwrap()
                .backup
                .insert(t, (key, last, head));
        }
    }

    /// The device restores: it gets a new generation before its first write.
    fn restore(&mut self, name: &str) {
        self.st.restore(name);
        self.flush();
        let ts: Vec<usize> = self.devs[name]
            .allowed
            .iter()
            .copied()
            .filter(|t| self.devs[name].backup.contains_key(t))
            .collect();
        for t in ts {
            let _ = self.register(name, t);
        }
    }

    /// The restored device writes `k` records on a view withheld down to its backup.
    fn restored_writes(&mut self, name: &str, t: usize, k: usize) {
        assert!(
            self.devs[name].keys.contains_key(&t),
            "restored device {name} holds no listed writer key in partition {t}"
        );
        let wk = self.key_of(name, t);
        let key = self.devs[name].keys[&t].1;
        let (bkey, blast, bhead) = self.devs[name].backup[&t].clone();
        let mut last = if key == bkey { blast } else { None };
        let mut head = bhead;
        let floor = self.reps[t].floor().unwrap();
        for _ in 0..k {
            let mut parents: BTreeSet<[u8; 32]> = head.iter().copied().collect();
            if let Some((_, h)) = &last {
                parents.insert(*h);
            }
            let parents: Vec<[u8; 32]> = parents.into_iter().collect();
            let rev = 1 + parents
                .iter()
                .map(|p| self.reps[t].record(&self.w.key_id, p).map_or(0, |r| r.rev))
                .max()
                .unwrap_or(0);
            let wseq = last.as_ref().map_or(1, |(r, _)| r.wseq + 1);
            let label = self.nm();
            let blk = self.block(t, floor, &label);
            let rec = CasUpdate::sign_as_writer(
                &wk,
                &self.tags[t],
                self.w.key_id,
                rev,
                floor,
                wseq,
                &parents,
                blk.content_hash(),
            )
            .unwrap();
            let h = rec.record_hash();
            assert_eq!(
                self.reps[t].apply_with_block(rec.clone(), &blk.to_canonical_bytes()),
                ApplyOutcome::Applied,
                "a restored write was not admitted"
            );
            last = Some((rec, h));
            head = Some(h);
        }
        self.check();
    }

    /// The device forks past the limit on purpose; then the steward alert fires, the generation is bumped and it registers.
    fn misbehave(&mut self, name: &str, t: usize) {
        let key = self.devs[name].keys[&t].1;
        self.exempt.insert(key);
        let wk = self.key_of(name, t);
        let floor = self.reps[t].floor().unwrap();
        for _ in 0..(SCALED.fork_limit + 2) {
            let label = self.nm();
            let blk = self.block(t, floor, &label);
            let rec = CasUpdate::sign_as_writer(
                &wk,
                &self.tags[t],
                self.w.key_id,
                1,
                floor,
                1,
                &[],
                blk.content_hash(),
            )
            .unwrap();
            self.reps[t].apply_with_block(rec, &blk.to_canonical_bytes());
        }
        assert!(
            self.reps[t].banned(&self.w.key_id).contains(&key),
            "a writer over its fork limit is not banned"
        );
        self.st.bump(name, t);
        self.flush();
        let _ = self.register(name, t);
    }

    fn leave(&mut self, name: &str, t: usize) {
        self.st.leave(name, t);
        let d = self.devs.get_mut(name).unwrap();
        d.allowed.remove(&t);
        d.keys.remove(&t);
        self.flush();
    }

    fn rejoin(&mut self, name: &str, t: usize) {
        self.st.rejoin(name, t);
        self.devs.get_mut(name).unwrap().allowed.insert(t);
        self.flush();
        let _ = self.register(name, t);
    }

    fn rebuild_steward(&mut self) {
        self.st = self.st.rebuilt();
        self.flush();
    }
}

fn realm(w: &World, seed: u64, q: Quirks) -> Realm<'_> {
    Realm::new(w, seed, q)
}

fn t1_removing_a_device_removes_every_key_it_has_in_every_partition_in_one_step(
    w: &World,
    q: Quirks,
) {
    let mut r = realm(w, 1, q);
    let d = r.enrol("d", &[0, 1, 2]);
    let e = r.enrol("e", &[0, 1, 2]);
    for t in 0..3 {
        r.write(&d, t);
        r.write(&e, t);
    }
    r.revoke(&d);
    for t in 0..3 {
        r.write(&e, t);
    }
}

fn t2_the_last_writer_of_a_partition_is_removed_by_an_empty_list(w: &World, q: Quirks) {
    let mut r = realm(w, 2, q);
    let s = r.enrol("s", &[0]);
    r.write(&s, 0);
    r.revoke(&s);
    assert_eq!(r.reps[0].status(&w.key_id), HeadStatus::None);
    assert!(r.emitted[0].last().unwrap().writers.is_empty());
}

fn t3_a_restored_device_gets_a_new_generation_before_its_first_write(w: &World, q: Quirks) {
    let mut r = realm(w, 3, q);
    let d = r.enrol("d", &[0]);
    let e = r.enrol("e", &[0]);
    r.write(&d, 0);
    r.backup(&d);
    r.write(&d, 0);
    r.write(&d, 0);
    r.write(&e, 0);
    r.restore(&d);
    r.restored_writes(&d, 0, SCALED.fork_limit as usize + 1);
    r.write(&d, 0);
}

fn t4_a_banned_device_recovers_with_a_new_generation(w: &World, q: Quirks) {
    let mut r = realm(w, 4, q);
    let m = r.enrol("m", &[0]);
    let a = r.enrol("a", &[0]);
    r.write(&a, 0);
    let old = r.devs[&m].keys[&0].1;
    r.misbehave(&m, 0);
    r.write(&m, 0);
    let x = r.enrol("x", &[0]);
    r.revoke(&x);
    let floor = r.reps[0].floor().unwrap();
    assert!(
        !r.reps[0].writers_at(floor).unwrap().contains(&old),
        "the banned old-generation key is still listed"
    );
    r.write(&m, 0);
}

fn t5_a_device_enrolled_again_after_removal_has_fresh_keys(w: &World, q: Quirks) {
    let mut r = realm(w, 5, q);
    let d = r.enrol("d", &[0, 1]);
    r.enrol("e", &[0]);
    r.write(&d, 0);
    r.revoke(&d);
    let d2 = r.enrol("d", &[0, 1]);
    r.write(&d2, 0);
    r.write(&d2, 1);
}

fn t6_leaving_a_partition_and_rejoining_it_takes_a_new_key(w: &World, q: Quirks) {
    let mut r = realm(w, 6, q);
    let e = r.enrol("e", &[0, 1]);
    r.enrol("f", &[1]);
    r.write(&e, 1);
    r.leave(&e, 1);
    r.rejoin(&e, 1);
    r.write(&e, 1);
}

fn t7_a_device_without_write_access_cannot_get_a_key_listed(w: &World, q: Quirks) {
    let mut r = realm(w, 7, q);
    let d = r.enrol("r", &[]);
    assert_eq!(r.register(&d, 0), Err("no write access to this partition"));
    assert!(r.devs[&d].keys.is_empty());
}

fn t8_a_full_partition_refuses_one_more_writer(w: &World, q: Quirks) {
    let mut r = realm(w, 8, q);
    for i in 0..=MAX_WRITERS {
        r.enrol(&format!("p{i}"), &[0]);
    }
    assert!(
        r.devs[&format!("p{MAX_WRITERS}")].keys.is_empty(),
        "a writer beyond the limit was listed"
    );
    assert_eq!(r.reps[0].eligible_writers().len(), MAX_WRITERS);
}

fn t9_a_steward_rebuilt_from_what_it_persisted_goes_on_removing_keys(w: &World, q: Quirks) {
    let mut r = realm(w, 9, q);
    let d = r.enrol("d", &[0, 1, 2]);
    r.enrol("e", &[0, 1]);
    r.write(&d, 2);
    r.rebuild_steward();
    r.revoke(&d);
}

/// A seeded mix of every steward operation, with the invariants checked after each step.
fn fuzz(w: &World, q: Quirks, cases: u64) {
    let mut rng = Rng(1221);
    for case in 0..cases {
        let mut r = realm(w, 1_221_000 + case, q);
        let mut alive: Vec<String> = Vec::new();
        let steps = 10 + rng.below(15);
        for _ in 0..steps {
            let live: Vec<String> = alive
                .iter()
                .filter(|n| !r.devs[*n].keys.is_empty())
                .cloned()
                .collect();
            let op = rng.below(100);
            let sets: [&[usize]; 4] = [&[0], &[0, 1], &[1, 2], &[0, 1, 2]];
            if op < 18 && alive.len() < 6 {
                let base = ["d", "e", "f", "g", "h"][rng.below(5)];
                let set = sets[rng.below(4)];
                alive.push(r.enrol(base, set));
            } else if op < 45 && !live.is_empty() {
                let n = &live[rng.below(live.len())];
                let ts: Vec<usize> = r.devs[n].keys.keys().copied().collect();
                r.write(n, ts[rng.below(ts.len())]);
            } else if op < 55 && alive.len() > 1 {
                let n = alive.remove(rng.below(alive.len()));
                r.revoke(&n);
            } else if op < 65 && !live.is_empty() {
                let n = live[rng.below(live.len())].clone();
                let ts: Vec<usize> = r.devs[&n].keys.keys().copied().collect();
                let t = ts[rng.below(ts.len())];
                r.write(&n, t);
                r.backup(&n);
                r.write(&n, t);
                r.write(&n, t);
                r.restore(&n);
                if r.devs[&n].keys.contains_key(&t) {
                    r.restored_writes(&n, t, SCALED.fork_limit as usize + 1);
                }
            } else if op < 73 && !live.is_empty() {
                let n = live[rng.below(live.len())].clone();
                let ts: Vec<usize> = r.devs[&n].keys.keys().copied().collect();
                let t = ts[rng.below(ts.len())];
                r.leave(&n, t);
                r.rejoin(&n, t);
                if r.devs[&n].keys.contains_key(&t) {
                    r.write(&n, t);
                }
            } else if op < 80 && !live.is_empty() {
                let n = live[rng.below(live.len())].clone();
                let ts: Vec<usize> = r.devs[&n].keys.keys().copied().collect();
                r.misbehave(&n, ts[rng.below(ts.len())]);
            } else if op < 88 {
                r.rebuild_steward();
            } else {
                r.removed_keys_check();
            }
        }
        r.removed_keys_check();
    }
}

type Wrong = fn(&mut Quirks);

fn run_all(w: &World, q: Quirks, fuzz_cases: u64) {
    t1_removing_a_device_removes_every_key_it_has_in_every_partition_in_one_step(w, q);
    t2_the_last_writer_of_a_partition_is_removed_by_an_empty_list(w, q);
    t3_a_restored_device_gets_a_new_generation_before_its_first_write(w, q);
    t4_a_banned_device_recovers_with_a_new_generation(w, q);
    t5_a_device_enrolled_again_after_removal_has_fresh_keys(w, q);
    t6_leaving_a_partition_and_rejoining_it_takes_a_new_key(w, q);
    t7_a_device_without_write_access_cannot_get_a_key_listed(w, q);
    t8_a_full_partition_refuses_one_more_writer(w, q);
    t9_a_steward_rebuilt_from_what_it_persisted_goes_on_removing_keys(w, q);
    fuzz(w, q, fuzz_cases);
}

#[test]
fn the_steward_scripts_hold_every_invariant() {
    let w = World::new();
    run_all(&w, Quirks::default(), 40);
}

#[test]
fn a_steward_that_is_wrong_in_any_of_eight_ways_is_noticed_by_the_scripts() {
    let w = World::new();
    let wrong: [(&str, Wrong); 8] = [
        ("lists a key it did not record", |q| {
            q.skip_roster_record = true
        }),
        ("restores without a new generation", |q| {
            q.no_restore_bump = true
        }),
        ("derives a device's root from its name", |q| {
            q.root_from_name = true
        }),
        ("lists a key without checking write access", |q| {
            q.no_write_access_check = true
        }),
        ("issues no list when a rotation would empty it", |q| {
            q.no_empty_list = true
        }),
        ("does not check that the partition is full", |q| {
            q.no_room_check = true
        }),
        ("loses its roster when rebuilt", |q| {
            q.roster_not_persisted = true
        }),
        ("rejoins without a new generation", |q| {
            q.no_rejoin_bump = true
        }),
    ];
    for (what, set) in wrong {
        let mut q = Quirks::default();
        set(&mut q);
        let caught =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run_all(&w, q, 10))).is_err();
        assert!(caught, "a steward that {what} was not noticed");
    }
}
