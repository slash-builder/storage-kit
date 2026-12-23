//! The head rule: the CAS head, the conflicts and the epoch floor of every key, as pure functions of the facts a replica
//! holds.
//!
//! A [`CasMutableStore`] serves one partition. It holds *facts*: the CAS records ([`CasUpdate`]) of any number of keys, the
//! blocks they name, the steward's writer lists ([`WriterList`]) and the realm-wide certificate facts
//! ([`CertStore`]: certificates and their revocations). Everything it answers (which records are stored, the floor, each
//! key's head, conflicts, status, banned writers and orphans) is a function of those facts alone. Two replicas that hold the
//! same facts answer the same, whatever order the facts arrived in, however often they were offered, and by whatever
//! route.
//!
//! ## Admission
//! A record is **stored** only when it is valid, every record it names is stored, its block is held, and the live writer
//! list **for the record's own epoch** names its writer. In order:
//!
//! 1. *Invalid for good* if it does not parse, its signature fails (`verify_strict`), or its tag is not this partition's.
//! 2. *Waits* if the writer is not on the live list for the record's epoch. Authorisation is at the record's own epoch and
//!    never against the current list, so a replica that has never seen a writer's records can still admit its history after
//!    the writer was removed.
//! 3. *Waits* if the block it names is not held. Block bytes are held only if they hash to the address they are offered
//!    under, are for this partition, **and a record held here names that address** (stored, unadmitted or waiting); bytes
//!    that do not are discarded and the record keeps waiting for the right ones. A block comes with its record
//!    ([`CasMutableStore::apply_with_block`], [`CasMutableStore::sync_from`]): one offered alone is held only for a record
//!    that is already here.
//! 4. *Invalid for good* if the block's header tag or epoch differs from the record's. The header is fixed by the hash.
//! 5. *Waits* if any parent is not stored.
//! 6. *Invalid for good* if `rev` is not `max(parent rev) + 1` (1 for a root; overflow is invalid).
//! 7. *Invalid for good* if `epoch` is below a parent's epoch.
//! 8. *Invalid for good* unless `wseq` is 1 with no parent by the same writer, or a parent by the same writer has `wseq - 1`.
//!
//! Every "invalid for good" reads only the record, its block's header and its parents, all fixed by hashes. Every "waits"
//! reads membership in sets that only grow (stored records, held blocks, live writer lists), with one exception below. So
//! a stored record stays stored, and a record that is invalid never becomes valid.
//!
//! A record that waits is **not stored, not counted and not offered to peers**. It may be kept in a local buffer
//! ([`CasMutableStore::with_waiting_capacity`]) so that it does not have to be offered again; the buffer's size has no
//! effect on what is stored once the missing facts are offered (a replica asks its peers for them: [`CasMutableStore::sync_from`]).
//! The bound is for the whole store, not for a key, and is in records and in bytes (a record costs its wire length and the
//! block held for it): when the buffer is full the oldest waiting records are dropped to make room for a new one, with the
//! blocks held only for them. A record that waits makes no per-key state; and each is indexed under
//! the facts it waits for (a missing parent, a missing block, a writer not yet listed for its epoch), so a new fact is
//! compared only with the records that wait for it.
//!
//! ## The floor, eligibility and the head
//! * A writer list is **live** when its steward certificate is held and neither revoked nor faulted, and the list for the
//!   epoch below it is live. The **floor** `F` is the highest epoch such that every epoch `1..=F` has a live list. The writers
//!   of an epoch are the union of its live lists, so a second list for an epoch can add writers and cannot remove one.
//! * A writer that is on the list for some epoch and absent from the list of a later epoch (up to `F`) is **removed**, for
//!   good, whatever later lists say.
//! * A key's **fork count** for a writer is that writer's number of stored records on the key minus the number of distinct
//!   `wseq` values among them, over all epochs. A writer whose fork count exceeds the limit is **banned** on that key.
//! * A record is **eligible** when its writer is on the list for `F`, is not removed and is not banned. An eligible record at
//!   epoch `F` is *current*; an eligible record below `F` is *below the floor*.
//! * The **candidates** are the eligible records that no other eligible record has as an ancestor. The **head** is the best
//!   candidate: current before below-the-floor, then the highest `rev`, then the lowest record hash compared as raw bytes.
//!   The other candidates are the **conflicts**. With no candidate there is no head (status `None`); this is never read as
//!   "no floor, so everything is current".
//! * The number of candidates is at most the number of writers on the list for `F` times `fork limit + 1`.
//! * The **orphans** are the stored records nothing else builds on that are not eligible (for example the last write of a
//!   writer who was then removed). They are informational; they are never the head or a conflict.
//!
//! ## Writer lists whose certificate is not held
//! A list names its certificate by serial. While that certificate is not held the signature cannot be checked, so the list
//! is held **unchecked, under its full wire bytes**: two copies with the same content and different signatures are two
//! entries, because nothing yet says which is genuine. An unchecked list counts for nothing and is never offered to a peer
//! or persisted, and the room for them is bounded (see [`CasMutableStore::add_list`]). Holding them saves a round trip and
//! promises nothing: a certificate is delivered before the lists it signs, and a list that is refused, displaced, evicted
//! or lost in a restart is offered again after its certificate is held.
//! When the certificate arrives every unchecked list is checked: those that verify are held as checked lists (one per body,
//! under the smallest signature that verified) and the rest are dropped. A checked list is the only kind a peer is offered.
//!
//! ## Steward certificates
//! Revoking a steward certificate voids every list signed under it, so the live lists, the floor and the stored set can
//! shrink: this is the one case in which a record leaves the stored set. Records that leave are kept as **unadmitted**
//! facts ([`CasMutableStore::unadmitted`]), are never offered or counted, and return as soon as lists that authorise them are
//! live again (for example the lists the successor steward re-issues).
//!
//! ## Reading
//! The rule reads no clock. [`CasMutableStore::read_status`] takes the newest ledger floor the caller holds, the time and
//! whether the device is at home, and answers [`ReadStatus::Stale`] when the floor is older than the window or names an
//! epoch this replica does not hold a live list for; callers fail closed on it.

use super::block::D1Block;
use super::cert::{
    CertAdded, CertStore, SharedCertStore, StewardCert, StewardCertRevocation, StewardSigner,
};
use super::error::{D1Error, D1Result};
use super::keys::PartitionTag;
use super::mutable::{CasUpdate, KEY_ID_LEN, MAX_PARENTS};
use super::pad::MAX_PADDED_LEN;
use super::writer::WriterKey;
use super::writer_list::{ListStanding, WriterList, MAX_LIST_WRITERS};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

/// The most forks (records minus distinct `wseq` values) a writer may have on one key before it is banned there.
pub const FORK_LIMIT: u64 = 3;
/// How many waiting records a store keeps by default, for the whole store.
pub const DEFAULT_WAITING_CAPACITY: usize = 1024;
/// How many bytes the waiting records of a store may cost together (default; a policy number, not a protocol one). A
/// record costs its wire length plus the length of the block held for it, whatever it waits for; a block that several
/// waiting records name is charged to each of them.
///
/// The default lets a block of the largest size ([`MAX_PADDED_LEN`]) wait with its record, with a mebibyte of room besides:
/// a record whose block is bigger than the bound can never wait (it is stored only if it arrives with its block and its
/// parents), so a bound below the largest block would cost liveness for the largest blocks.
pub const DEFAULT_WAITING_BYTES: usize = MAX_PADDED_LEN + 1024 * 1024;
/// How many lists whose steward certificate is not held a store keeps (all bodies together). With
/// [`MAX_UNCHECKED_PER_SERIAL`] it takes at least four serials to fill the room, and a list is a few kilobytes at most, so
/// a store holds a few mebibytes of them.
pub const MAX_UNCHECKED_LISTS: usize = 1024;
/// How many distinct signatures over one list body a store keeps while the certificate is not held: the smallest ones.
pub const MAX_UNCHECKED_PER_BODY: usize = 4;
/// How many unchecked lists a store keeps under one certificate serial (the oldest go first). A steward that is replaced
/// re-issues the lists of every epoch of a partition (`1..=F`), so the number is above the epochs a long-lived partition
/// plausibly reaches (a rotation for each device that leaves) before its successor certificate is held: with more
/// rotations than this the oldest re-issued lists wait no longer, and are offered again after the certificate
/// ([`CasMutableStore::add_list`]).
pub const MAX_UNCHECKED_PER_SERIAL: usize = 256;
/// How old the newest ledger floor may be before a reader that is not at home fails closed, in seconds (24 hours).
pub const MAX_AGE_AWAY_SECS: u64 = 24 * 60 * 60;
/// How old the newest ledger floor may be before a reader at home fails closed, in seconds (7 days).
pub const MAX_AGE_HOME_SECS: u64 = 7 * 24 * 60 * 60;

/// The most records [`CasMutableStore::load_persisted_facts`] takes in one set (2^18).
pub const MAX_PERSISTED_RECORDS: usize = 1 << 18;
/// The most bytes of blocks [`CasMutableStore::load_persisted_facts`] takes in one set (256 MiB).
pub const MAX_PERSISTED_BLOCK_BYTES: usize = 1 << 28;
/// The most certificates, the most revocations and the most writer lists [`CasMutableStore::load_persisted_facts`] takes
/// in one set, each (2^14).
pub const MAX_PERSISTED_STEWARD_FACTS: usize = 1 << 14;

/// The numbers of the rule that are scaled down in small test universes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Limits {
    pub fork_limit: u64,
    /// The most writers a live list may name, and the most the union for one epoch may hold before the store reports a
    /// steward fault.
    pub max_writers: usize,
    /// The most lists held while their certificate is not (all bodies together).
    pub max_unchecked: usize,
    /// The most distinct signatures held over one list body while the certificate is not held.
    pub max_unchecked_per_body: usize,
    /// The most unchecked lists held under one certificate serial.
    pub max_unchecked_per_serial: usize,
}

impl Limits {
    pub(crate) const SPEC: Limits = Limits {
        fork_limit: FORK_LIMIT,
        max_writers: MAX_LIST_WRITERS,
        max_unchecked: MAX_UNCHECKED_LISTS,
        max_unchecked_per_body: MAX_UNCHECKED_PER_BODY,
        max_unchecked_per_serial: MAX_UNCHECKED_PER_SERIAL,
    };
}

/// A fact a waiting record needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Dependency {
    /// A live writer list for this epoch naming the record's writer.
    WriterList { epoch: u64 },
    /// The block with this content address.
    Block([u8; 32]),
    /// The stored record with this hash.
    Parent([u8; 32]),
}

/// Why a record can never be stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvalidReason {
    /// A parse rule is broken (see [`super::mutable`]).
    Malformed,
    /// The signature does not verify (strictly).
    Signature,
    /// The record is for another partition.
    OtherPartition,
    /// The block's header names another partition or epoch than the record does.
    BlockHeader,
    /// `rev` is not one more than the highest parent's.
    Rev,
    /// A parent's `rev` is at the largest value, so one more would overflow.
    RevOverflow,
    /// `epoch` is below a parent's.
    EpochBelowParent,
    /// `wseq` does not continue the writer's own chain.
    WriterSequence,
}

/// What [`CasMutableStore::apply`] did with a record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApplyOutcome {
    /// Already stored; nothing changed.
    Known,
    /// Stored (and so is anything that was waiting only for it).
    Applied,
    /// Not stored: these facts are missing. The record may be kept in the local buffer. Re-offer it after the facts arrive.
    Waiting(Vec<Dependency>),
    /// Never storable.
    Invalid(InvalidReason),
}

/// What a block offered to [`CasMutableStore::add_block_bytes`] came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockAdded {
    Held,
    /// Already held.
    Known,
    /// The bytes do not hash to the address they were offered under, are not a block, or are for another partition:
    /// nothing was stored.
    Discarded,
    /// The bytes are a block of this partition, but no record held here names the address: nothing was stored. Offer it
    /// again with its record ([`CasMutableStore::apply_with_block`]).
    Unreferenced,
}

/// What [`CasMutableStore::add_list`] did with a list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListAdded {
    /// The list is now held: checked against its certificate and counting (or void), or, when the certificate is not held,
    /// kept unchecked under its full bytes (see [`CasMutableStore::add_list`]).
    New,
    /// The list was already held: the same bytes, or a checked list with the same body (the smaller signature is the one
    /// kept).
    AlreadyHeld,
    /// The certificate is not held and this body already has the most signatures allowed, all smaller than this one: the
    /// list is not held. Offer it again once the certificate is held.
    Full,
}

/// Whether the head of a key is at the floor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HeadStatus {
    /// No eligible record: the key has no head.
    #[default]
    None,
    /// The head's epoch is the floor.
    Current,
    /// The head is an eligible record below the floor.
    BelowFloor,
}

/// What a reader may rely on: the head's status, or `Stale` when the ledger floor it holds is too old or ahead of this
/// replica.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadStatus {
    None,
    Current,
    BelowFloor,
    Stale,
}

/// The newest ledger floor a caller holds for a partition, adapted by the caller from the ledger it reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochFloor {
    pub tag: PartitionTag,
    /// The epoch the ledger names as the partition's floor.
    pub epoch: u64,
    pub ledger_seq: u64,
    /// When the ledger signed it, in seconds since the Unix epoch (UTC).
    pub issued_at: u64,
}

/// The head of a key, as a summary of the record at the top.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasHead {
    pub record_hash: [u8; 32],
    pub rev: u64,
    pub epoch: u64,
    pub target_block_hash: [u8; 32],
    pub writer_pub: [u8; 32],
}

impl CasHead {
    fn of(hash: [u8; 32], r: &CasUpdate) -> Self {
        CasHead {
            record_hash: hash,
            rev: r.rev,
            epoch: r.epoch,
            target_block_hash: r.target_block_hash,
            writer_pub: r.writer_pub,
        }
    }
}

/// What [`CasMutableStore::remove_writer`] issued.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriterRemoval {
    /// The list for the next epoch, held by the store that issued it and to be published with the rotation's grants.
    pub list: WriterList,
    /// The keys the call named that were eligible writers and are not on the list, in ascending order. A key the call
    /// named that was not listed here is not in it.
    pub removed: Vec<[u8; 32]>,
}

/// What [`CasMutableStore::sync_from`] did with a peer's records.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Records that are now stored.
    pub applied: usize,
    /// Offered records that are not stored because a fact they need is missing here (the peer still holds them).
    pub waiting: usize,
    /// Offered records that can never be stored, with the reason.
    pub invalid: Vec<([u8; 32], InvalidReason)>,
}

/// Everything a replica holds, in an order that rebuilds it: what to persist, and what a peer is offered.
///
/// A fact set from a peer reaches a replica as the peer's offer ([`CasMutableStore::sync_from`]). A replica's own
/// persisted facts ([`CasMutableStore::persisted_facts`]) come back with [`CasMutableStore::load_persisted_facts`], which
/// checks every fact as live ingestion does and refuses a set larger than the bounds below. The method that keeps every
/// record that waits, without a bound, stays crate-private:
///
/// ```compile_fail,E0624
/// use storage_kit::d1::*;
/// fn load(store: &mut CasMutableStore, facts: FactSet) {
///     store.import_facts(facts);
/// }
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FactSet {
    pub certificates: Vec<StewardCert>,
    pub revocations: Vec<StewardCertRevocation>,
    /// Lists that have been checked against their certificate. Only these are ever offered to a peer.
    pub lists: Vec<WriterList>,
    /// `(address, bytes)`.
    pub blocks: Vec<([u8; 32], Vec<u8>)>,
    pub records: Vec<CasUpdate>,
}

/// The whole observable state of one key on one replica, for comparing replicas.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub stored: BTreeSet<[u8; 32]>,
    /// Every steward fact held, by its bytes: `b'L'` + a list's wire form (signature included: a checked list under the
    /// smallest signature that verified, an unchecked list under each signature it was offered with), `b'C'` + a
    /// certificate's wire form and `b'R'` + a revocation's wire form.
    pub steward_facts: BTreeSet<Vec<u8>>,
    /// The floor; 0 when there is no live list for epoch 1.
    pub floor: u64,
    pub head: Option<[u8; 32]>,
    pub conflicts: BTreeSet<[u8; 32]>,
    pub status: HeadStatus,
    pub banned: BTreeSet<[u8; 32]>,
    pub orphans: BTreeSet<[u8; 32]>,
    pub steward_fault: bool,
}

// -------------------------------------------------------------------------------------------------------------------

/// The effective writer lists: a pure function of the live lists held.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct WriterView {
    /// Epoch -> the union of the writers of every live list for it, for the epochs `1..=floor` only.
    by_epoch: BTreeMap<u64, BTreeSet<[u8; 32]>>,
    floor: u64,
    /// Writers on the list of some epoch and absent from a later one (up to the floor).
    removed: BTreeSet<[u8; 32]>,
    /// The writers on the list for the floor that were never removed.
    eligible: BTreeSet<[u8; 32]>,
    /// Some epoch's union is larger than the limit.
    fault: bool,
}

impl WriterView {
    fn build<'a>(live: impl Iterator<Item = &'a WriterList>, max_writers: usize) -> Self {
        let mut all: BTreeMap<u64, BTreeSet<[u8; 32]>> = BTreeMap::new();
        for l in live {
            all.entry(l.epoch)
                .or_default()
                .extend(l.writers.iter().copied());
        }
        // A list counts only when the epoch below it has a live list: the floor is the top of the unbroken chain.
        let mut floor = 0u64;
        while let Some(next) = floor.checked_add(1) {
            if !all.contains_key(&next) {
                break;
            }
            floor = next;
        }
        all.retain(|e, _| *e <= floor);
        let mut removed = BTreeSet::new();
        let mut seen: BTreeSet<[u8; 32]> = BTreeSet::new();
        for set in all.values() {
            removed.extend(seen.difference(set).copied());
            seen.extend(set.iter().copied());
        }
        let eligible = all
            .get(&floor)
            .map(|w| w.difference(&removed).copied().collect())
            .unwrap_or_default();
        let fault = all.values().any(|w| w.len() > max_writers);
        WriterView {
            by_epoch: all,
            floor,
            removed,
            eligible,
            fault,
        }
    }

    fn lists(&self, epoch: u64, writer: &[u8; 32]) -> bool {
        self.by_epoch
            .get(&epoch)
            .is_some_and(|w| w.contains(writer))
    }
}

/// A block held: only bytes that hash to their address and parse as a block, with the header the rule reads.
#[derive(Clone, Debug, PartialEq, Eq)]
struct HeldBlock {
    bytes: Vec<u8>,
    tag: PartitionTag,
    epoch: u64,
}

#[cfg(test)]
impl HeldBlock {
    fn for_tests(bytes: &[u8]) -> Self {
        let b = D1Block::from_canonical_bytes(bytes).expect("a block");
        HeldBlock {
            bytes: bytes.to_vec(),
            tag: b.tag,
            epoch: b.epoch_id,
        }
    }
}

#[derive(Clone)]
struct HeldList {
    list: WriterList,
    standing: ListStanding,
}

/// What the rule says of one record, given the stored set.
enum Verdict {
    Ok,
    Wait(Vec<Dependency>),
    Bad(InvalidReason),
}

/// The facts admission reads, borrowed from a store.
struct Rule<'a> {
    tag: &'a PartitionTag,
    writers: &'a WriterView,
    blocks: &'a BTreeMap<[u8; 32], HeldBlock>,
    /// Blocks offered together with the records being checked. They count for the check, and are held only if a record
    /// that is held names them.
    staged: &'a BTreeMap<[u8; 32], HeldBlock>,
}

impl Rule<'_> {
    /// Admission. The record is already known to parse, to verify and to be for this partition.
    fn check(&self, r: &CasUpdate, stored: &BTreeMap<[u8; 32], CasUpdate>) -> Verdict {
        if r.tag != *self.tag {
            return Verdict::Bad(InvalidReason::OtherPartition);
        }
        if !self.writers.lists(r.epoch, &r.writer_pub) {
            return Verdict::Wait(vec![Dependency::WriterList { epoch: r.epoch }]);
        }
        let Some(block) = self
            .blocks
            .get(&r.target_block_hash)
            .or_else(|| self.staged.get(&r.target_block_hash))
        else {
            return Verdict::Wait(vec![Dependency::Block(r.target_block_hash)]);
        };
        if block.tag != r.tag || block.epoch != r.epoch {
            return Verdict::Bad(InvalidReason::BlockHeader);
        }
        let missing: Vec<Dependency> = r
            .parents
            .iter()
            .filter(|p| !stored.contains_key(*p))
            .map(|p| Dependency::Parent(*p))
            .collect();
        if !missing.is_empty() {
            return Verdict::Wait(missing);
        }
        let parents: Vec<&CasUpdate> = r.parents.iter().map(|p| &stored[p]).collect();
        let expected = match parents.iter().map(|p| p.rev).max() {
            None => 1,
            Some(m) => match m.checked_add(1) {
                Some(n) => n,
                None => return Verdict::Bad(InvalidReason::RevOverflow),
            },
        };
        if r.rev != expected {
            return Verdict::Bad(InvalidReason::Rev);
        }
        if parents.iter().any(|p| r.epoch < p.epoch) {
            return Verdict::Bad(InvalidReason::EpochBelowParent);
        }
        let mut own = parents.iter().filter(|p| p.writer_pub == r.writer_pub);
        let chained = if r.wseq == 1 {
            own.next().is_none()
        } else {
            own.any(|p| p.wseq == r.wseq - 1)
        };
        if !chained {
            return Verdict::Bad(InvalidReason::WriterSequence);
        }
        Verdict::Ok
    }
}

/// A record on its way into a stored set, with where it came from.
struct Pending {
    hash: [u8; 32],
    record: CasUpdate,
    /// It was stored or unadmitted before, so if it cannot be admitted again it is retained as unadmitted.
    retain: bool,
    /// Where it came in the order of arrival, if it was waiting (the oldest waiting record is the first to go).
    age: u64,
}

/// The least fixpoint of admission: add every record whose check is `Ok` until nothing more is. Returns the records still
/// waiting, with what each waits for. Records that can never be stored are reported to `bad`.
fn admit_fixpoint(
    rule: &Rule,
    stored: &mut BTreeMap<[u8; 32], CasUpdate>,
    mut todo: Vec<Pending>,
    bad: &mut Vec<([u8; 32], InvalidReason)>,
) -> Vec<(Pending, Vec<Dependency>)> {
    // Ascending `rev` is a topological order, so one pass usually admits everything that can be.
    todo.sort_by_key(|p| (p.record.rev, p.hash));
    loop {
        let mut progress = false;
        let mut next = Vec::new();
        for p in todo {
            if stored.contains_key(&p.hash) {
                continue;
            }
            match rule.check(&p.record, stored) {
                Verdict::Ok => {
                    stored.insert(p.hash, p.record);
                    progress = true;
                }
                Verdict::Wait(deps) => next.push((p, deps)),
                Verdict::Bad(why) => bad.push((p.hash, why)),
            }
        }
        if !progress || next.is_empty() {
            return next;
        }
        todo = next.into_iter().map(|(p, _)| p).collect();
    }
}

/// Everything the rule derives for one key from its stored records.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct KeyView {
    head: Option<[u8; 32]>,
    conflicts: Vec<[u8; 32]>,
    status: HeadStatus,
    banned: BTreeSet<[u8; 32]>,
    orphans: BTreeSet<[u8; 32]>,
}

fn compute_view(
    writers: &WriterView,
    limits: Limits,
    stored: &BTreeMap<[u8; 32], CasUpdate>,
) -> KeyView {
    // Fork counts: records minus distinct `wseq`, per writer, over every epoch.
    let mut counts: BTreeMap<[u8; 32], (u64, BTreeSet<u64>)> = BTreeMap::new();
    for r in stored.values() {
        let e = counts.entry(r.writer_pub).or_default();
        e.0 += 1;
        e.1.insert(r.wseq);
    }
    let banned: BTreeSet<[u8; 32]> = counts
        .into_iter()
        .filter(|(_, (n, seqs))| n - seqs.len() as u64 > limits.fork_limit)
        .map(|(w, _)| w)
        .collect();
    // 2 = current, 1 = below the floor, 0 = never eligible.
    let tier = |r: &CasUpdate| -> u8 {
        if !writers.eligible.contains(&r.writer_pub) || banned.contains(&r.writer_pub) {
            0
        } else if r.epoch == writers.floor {
            2
        } else {
            1
        }
    };
    // The candidates are the maxima of the eligible records: those that no eligible record has as an ancestor. An ancestor
    // may be reached through records that are not eligible themselves.
    let mut covered: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut stack: Vec<[u8; 32]> = stored
        .values()
        .filter(|r| tier(r) > 0)
        .flat_map(|r| r.parents.iter().copied())
        .collect();
    while let Some(h) = stack.pop() {
        if covered.insert(h) {
            if let Some(p) = stored.get(&h) {
                stack.extend(p.parents.iter().copied());
            }
        }
    }
    let mut candidates: Vec<([u8; 32], &CasUpdate, u8)> = stored
        .iter()
        .map(|(h, r)| (*h, r, tier(r)))
        .filter(|(h, _, t)| *t > 0 && !covered.contains(h))
        .collect();
    candidates.sort_by_key(|(h, r, t)| (Reverse(*t), Reverse(r.rev), *h));
    let head = candidates.first().map(|(h, _, _)| *h);
    let status = match candidates.first() {
        None => HeadStatus::None,
        Some((_, _, 2)) => HeadStatus::Current,
        Some(_) => HeadStatus::BelowFloor,
    };
    let mut conflicts: Vec<[u8; 32]> = candidates.iter().skip(1).map(|(h, _, _)| *h).collect();
    conflicts.sort_unstable();
    // Orphans: records nothing builds on that are not eligible.
    let built_on: BTreeSet<[u8; 32]> = stored
        .values()
        .flat_map(|r| r.parents.iter().copied())
        .collect();
    let orphans = stored
        .iter()
        .filter(|(h, r)| !built_on.contains(*h) && tier(r) == 0)
        .map(|(h, _)| *h)
        .collect();
    KeyView {
        head,
        conflicts,
        status,
        banned,
        orphans,
    }
}

/// Lists whose certificate is not held: local, bounded, never offered, never persisted. Each is held under its full wire
/// bytes and has an age (the oldest are dropped first when a bound is reached).
#[derive(Clone, Debug, Default)]
struct Unchecked {
    lists: BTreeMap<Vec<u8>, (WriterList, u64)>,
    by_age: BTreeMap<u64, Vec<u8>>,
    next_age: u64,
}

impl Unchecked {
    fn len(&self) -> usize {
        self.lists.len()
    }

    fn contains(&self, wire: &[u8]) -> bool {
        self.lists.contains_key(wire)
    }

    fn insert(&mut self, wire: Vec<u8>, list: WriterList) {
        let age = self.next_age;
        self.insert_aged(wire, list, age);
    }

    fn insert_aged(&mut self, wire: Vec<u8>, list: WriterList, age: u64) {
        self.next_age = self.next_age.max(age + 1);
        self.by_age.insert(age, wire.clone());
        self.lists.insert(wire, (list, age));
    }

    fn remove(&mut self, wire: &[u8]) {
        if let Some((_, age)) = self.lists.remove(wire) {
            self.by_age.remove(&age);
        }
    }

    /// The oldest list satisfying `which`.
    fn oldest(&self, which: impl Fn(&WriterList) -> bool) -> Option<Vec<u8>> {
        self.by_age
            .values()
            .find(|w| which(&self.lists[*w].0))
            .cloned()
    }

    fn take_all(&mut self) -> Vec<(Vec<u8>, WriterList, u64)> {
        self.by_age.clear();
        std::mem::take(&mut self.lists)
            .into_iter()
            .map(|(w, (l, a))| (w, l, a))
            .collect()
    }
}

/// A record that waits for a fact, with what it waits for.
#[derive(Clone, Debug)]
struct WaitingRecord {
    record: CasUpdate,
    deps: Vec<Dependency>,
    /// Order of arrival: the oldest waiting record is the first to be dropped when the buffer is full.
    age: u64,
    /// What it costs the buffer's byte bound: its wire length plus the length of the block held for it, whatever it waits
    /// for. Raised when the block it names becomes held ([`CasMutableStore::charge_block`]).
    cost: usize,
}

/// The records that wait for a fact, for the whole store: local, bounded as a whole, never offered, never counted. Each
/// is indexed under the facts it waits for, so that a new fact finds only the records it can unblock.
#[derive(Clone, Debug, Default)]
struct Waiting {
    records: BTreeMap<[u8; 32], WaitingRecord>,
    /// Missing parent -> the waiting records that name it.
    by_parent: BTreeMap<[u8; 32], BTreeSet<[u8; 32]>>,
    /// Missing block address -> the waiting records that name it.
    by_block: BTreeMap<[u8; 32], BTreeSet<[u8; 32]>>,
    /// `(epoch, writer)` not on the live list for that epoch -> the waiting records by that writer at that epoch.
    by_writer: BTreeMap<(u64, [u8; 32]), BTreeSet<[u8; 32]>>,
    /// Block address -> the waiting records whose `target_block_hash` it is, whatever they wait for: a block that becomes
    /// held is charged to each of them.
    by_target: BTreeMap<[u8; 32], BTreeSet<[u8; 32]>>,
    /// Age -> record, so the oldest is found without a scan.
    by_age: BTreeMap<u64, [u8; 32]>,
    next_age: u64,
    /// The sum of the costs of the waiting records.
    bytes: usize,
}

impl Waiting {
    fn len(&self) -> usize {
        self.records.len()
    }

    fn contains(&self, hash: &[u8; 32]) -> bool {
        self.records.contains_key(hash)
    }

    fn index(&mut self, hash: [u8; 32], record: &CasUpdate, deps: &[Dependency]) {
        self.by_target
            .entry(record.target_block_hash)
            .or_default()
            .insert(hash);
        for d in deps {
            match d {
                Dependency::Parent(p) => self.by_parent.entry(*p).or_default().insert(hash),
                Dependency::Block(a) => self.by_block.entry(*a).or_default().insert(hash),
                Dependency::WriterList { epoch } => self
                    .by_writer
                    .entry((*epoch, record.writer_pub))
                    .or_default()
                    .insert(hash),
            };
        }
    }

    fn unindex(&mut self, hash: &[u8; 32], record: &CasUpdate, deps: &[Dependency]) {
        fn drop_from<K: Ord>(map: &mut BTreeMap<K, BTreeSet<[u8; 32]>>, key: K, hash: &[u8; 32]) {
            if let Some(set) = map.get_mut(&key) {
                set.remove(hash);
                if set.is_empty() {
                    map.remove(&key);
                }
            }
        }
        drop_from(&mut self.by_target, record.target_block_hash, hash);
        for d in deps {
            match d {
                Dependency::Parent(p) => drop_from(&mut self.by_parent, *p, hash),
                Dependency::Block(a) => drop_from(&mut self.by_block, *a, hash),
                Dependency::WriterList { epoch } => {
                    drop_from(&mut self.by_writer, (*epoch, record.writer_pub), hash)
                }
            }
        }
    }

    /// A new arrival: the youngest.
    fn insert(&mut self, hash: [u8; 32], record: CasUpdate, deps: Vec<Dependency>, cost: usize) {
        let age = self.next_age;
        self.insert_aged(hash, record, deps, age, cost);
    }

    fn insert_aged(
        &mut self,
        hash: [u8; 32],
        record: CasUpdate,
        deps: Vec<Dependency>,
        age: u64,
        cost: usize,
    ) {
        self.next_age = self.next_age.max(age + 1);
        self.index(hash, &record, &deps);
        self.by_age.insert(age, hash);
        self.bytes += cost;
        self.records.insert(
            hash,
            WaitingRecord {
                record,
                deps,
                age,
                cost,
            },
        );
    }

    /// The same record (and its place in the order of arrival), now waiting for these facts at this cost.
    fn reindex(&mut self, hash: &[u8; 32], deps: Vec<Dependency>, cost: usize) {
        if let Some(w) = self.remove_entry(hash) {
            self.insert_aged(*hash, w.record, deps, w.age, cost);
        }
    }

    fn remove_entry(&mut self, hash: &[u8; 32]) -> Option<WaitingRecord> {
        let w = self.records.remove(hash)?;
        self.unindex(hash, &w.record, &w.deps);
        self.by_age.remove(&w.age);
        self.bytes -= w.cost;
        Some(w)
    }

    fn remove(&mut self, hash: &[u8; 32]) -> Option<CasUpdate> {
        self.remove_entry(hash).map(|w| w.record)
    }

    /// The waiting records whose `target_block_hash` is `address`.
    fn naming(&self, address: &[u8; 32]) -> Vec<[u8; 32]> {
        self.by_target
            .get(address)
            .map_or_else(Vec::new, |set| set.iter().copied().collect())
    }

    /// Change what a waiting record costs, keeping the total.
    fn set_cost(&mut self, hash: &[u8; 32], cost: usize) {
        if let Some(w) = self.records.get_mut(hash) {
            self.bytes = self.bytes - w.cost + cost;
            w.cost = cost;
        }
    }

    /// The oldest waiting record.
    fn oldest(&self) -> Option<[u8; 32]> {
        self.by_age.values().next().copied()
    }

    /// Every waiting record with its age, emptying the buffer.
    fn take_all(&mut self) -> Vec<([u8; 32], CasUpdate, u64)> {
        let all = std::mem::take(&mut self.records);
        self.by_parent.clear();
        self.by_block.clear();
        self.by_writer.clear();
        self.by_target.clear();
        self.by_age.clear();
        self.bytes = 0;
        all.into_iter().map(|(h, w)| (h, w.record, w.age)).collect()
    }
}

/// What a fact that has just arrived can unblock.
#[derive(Default)]
struct Seeds {
    /// Records that have just been stored: the waiting records that name them as a parent, and their key's unadmitted
    /// records.
    stored: Vec<([u8; KEY_ID_LEN], [u8; 32])>,
    /// Blocks that have just been held.
    blocks: Vec<[u8; 32]>,
    /// `(epoch, writer)` pairs that the live lists newly name.
    writers: Vec<(u64, [u8; 32])>,
}

/// The records of one key. A key has an entry only while it has a stored or an unadmitted record.
#[derive(Clone, Debug, Default)]
struct KeyRecords {
    /// `S`: valid, closed under parents, authorised. Replicated.
    stored: BTreeMap<[u8; 32], CasUpdate>,
    /// Records that left `stored` because a certificate revocation voided the lists that authorised them. Kept, never
    /// offered, never counted.
    unadmitted: BTreeMap<[u8; 32], CasUpdate>,
    view: KeyView,
    /// `view` is out of date.
    dirty: bool,
}

/// One partition's signed CAS records, their blocks, the writer lists and certificate facts that authorise them, and
/// everything the head rule derives from them. See the module docs.
///
/// **Certificate facts are the replica's, not the partition's.** The store reads them through a [`SharedCertStore`]; give
/// the stores of one replica, and its [`super::grant::DeviceKeyring`], clones of one handle and a certificate or revocation
/// that any of them learns is known to all. What the store derived from them is brought up to date by
/// [`CasMutableStore::sync_certificates`], which every operation that changes the store calls first; until it has run,
/// [`CasMutableStore::needs_certificate_sync`] is true and [`CasMutableStore::floor_is_fresh`] is false (readers fail
/// closed). **A clone of the store is a copy of this partition's state with a copy of the certificate facts**, not a
/// handle on them.
pub struct CasMutableStore {
    tag: PartitionTag,
    limits: Limits,
    waiting_capacity: usize,
    waiting_bytes: usize,
    certs: SharedCertStore,
    /// The [`CertStore::generation`] the derived state was last brought up to.
    certs_seen: u64,
    /// Every list checked against its certificate, by its signed body. A body is held under one signature: the smallest
    /// that verified.
    lists: BTreeMap<Vec<u8>, HeldList>,
    /// Lists whose certificate is not held, by their full wire bytes: each distinct signature is its own entry, so no
    /// copy can stand in for another. Local, bounded, never offered, and counts for nothing. When the certificate arrives
    /// each is checked: those that verify join `lists`, the rest are dropped.
    unchecked: Unchecked,
    /// Blocks held: only those named by a record held (stored, unadmitted or waiting).
    blocks: BTreeMap<[u8; 32], HeldBlock>,
    /// How many held records name each block address. A block is held while this is not zero.
    block_refs: BTreeMap<[u8; 32], usize>,
    waiting: Waiting,
    keys: BTreeMap<[u8; KEY_ID_LEN], KeyRecords>,
    writers: WriterView,
    /// How many waiting and unadmitted records have been looked at again since the store was made (a measure for tests).
    examined: u64,
}

impl Clone for CasMutableStore {
    fn clone(&self) -> Self {
        Self {
            tag: self.tag,
            limits: self.limits,
            waiting_capacity: self.waiting_capacity,
            waiting_bytes: self.waiting_bytes,
            // A copy of the facts, so that the clone is a replica of its own (see the type's docs).
            certs: SharedCertStore::new(self.certs.snapshot()),
            certs_seen: self.certs_seen,
            lists: self.lists.clone(),
            unchecked: self.unchecked.clone(),
            blocks: self.blocks.clone(),
            block_refs: self.block_refs.clone(),
            waiting: self.waiting.clone(),
            keys: self.keys.clone(),
            writers: self.writers.clone(),
            examined: self.examined,
        }
    }
}

fn lift(h: [u8; 32], r: CasUpdate, retain: bool) -> Pending {
    Pending {
        hash: h,
        record: r,
        retain,
        age: 0,
    }
}

/// Hold a checked list under its body. A body already held keeps the smaller signature, whichever arrived first. Returns
/// whether the body is new.
fn insert_checked(
    lists: &mut BTreeMap<Vec<u8>, HeldList>,
    list: WriterList,
    standing: ListStanding,
) -> bool {
    match lists.get_mut(&list.identity()) {
        Some(held) => {
            if list.signature < held.list.signature {
                held.list = list;
            }
            false
        }
        None => {
            lists.insert(list.identity(), HeldList { list, standing });
            true
        }
    }
}

impl CasMutableStore {
    /// An empty store for the partition labelled `tag`, trusting the realm root `certs` pins and holding the certificate
    /// facts already in it. Pass a [`CertStore`] for a store of its own, or a clone of the replica's [`SharedCertStore`]
    /// to share the replica's certificate facts.
    pub fn new(tag: PartitionTag, certs: impl Into<SharedCertStore>) -> Self {
        Self::with_limits(tag, certs, Limits::SPEC)
    }

    pub(crate) fn with_limits(
        tag: PartitionTag,
        certs: impl Into<SharedCertStore>,
        limits: Limits,
    ) -> Self {
        let certs = certs.into();
        Self {
            tag,
            limits,
            waiting_capacity: DEFAULT_WAITING_CAPACITY,
            waiting_bytes: DEFAULT_WAITING_BYTES,
            certs_seen: certs.generation(),
            certs,
            lists: BTreeMap::new(),
            unchecked: Unchecked::default(),
            blocks: BTreeMap::new(),
            block_refs: BTreeMap::new(),
            waiting: Waiting::default(),
            keys: BTreeMap::new(),
            writers: WriterView::default(),
            examined: 0,
        }
    }

    /// How many waiting records the local buffer keeps, for the whole store (default [`DEFAULT_WAITING_CAPACITY`]). Zero
    /// keeps none: a record that waits is dropped, with the block that came with it, and must be offered again. When the
    /// buffer is full the oldest waiting record is dropped for a new one. The buffer holds no state: it only saves
    /// re-offering. See also [`CasMutableStore::with_waiting_bytes`].
    pub fn with_waiting_capacity(mut self, capacity: usize) -> Self {
        self.waiting_capacity = capacity;
        self
    }

    /// How many bytes the local buffer's records may cost together, for the whole store (default
    /// [`DEFAULT_WAITING_BYTES`]; a record costs its wire length plus the block held for it, whatever it waits for).
    pub fn with_waiting_bytes(mut self, bytes: usize) -> Self {
        self.waiting_bytes = bytes;
        self
    }

    pub fn tag(&self) -> &PartitionTag {
        &self.tag
    }

    /// A copy of the certificate facts the replica holds now (shared with every holder of the same handle). It holds
    /// nothing: it does not change when the replica learns more, and keeping it stalls no one.
    pub fn certificates(&self) -> CertStore {
        self.certs.snapshot()
    }

    /// The handle on the replica's certificate facts, to give to the other holders.
    pub fn certificate_handle(&self) -> &SharedCertStore {
        &self.certs
    }

    /// Whether the replica's certificate facts have changed since this store last took them into account (a holder of the
    /// same handle learned a certificate or a revocation). While true the store's answers are as of the last sync, and
    /// [`CasMutableStore::floor_is_fresh`] is false.
    pub fn needs_certificate_sync(&self) -> bool {
        self.certs.generation() != self.certs_seen
    }

    /// Take the replica's certificate facts into account: every list is judged again against them and the stored set is
    /// recomputed. Every operation that changes the store does this first; call it to bring a store that only reads up to
    /// date after another holder learned something.
    pub fn sync_certificates(&mut self) {
        let seen = self.certs.generation();
        if seen != self.certs_seen {
            self.certs_seen = seen;
            self.certificate_facts_changed();
        }
    }

    fn rule<'a>(&'a self, staged: &'a BTreeMap<[u8; 32], HeldBlock>) -> Rule<'a> {
        Rule {
            tag: &self.tag,
            writers: &self.writers,
            blocks: &self.blocks,
            staged,
        }
    }

    // ---- steward facts -------------------------------------------------------------------------------------------

    /// Hold a steward certificate (verified under the pinned root). A certificate can make lists that were waiting for it
    /// live, and a second certificate for one serial voids the serial.
    pub fn add_certificate(&mut self, cert: &StewardCert) -> D1Result<CertAdded> {
        let added = self.certs.add_certificate(cert)?;
        self.sync_certificates();
        Ok(added)
    }

    /// Hold a realm-root revocation of a steward certificate. Every list signed under it stops counting, so the floor and
    /// the stored set are recomputed from every record held; records that lose their authorisation are kept as unadmitted.
    /// Returns whether it revoked a serial that was not revoked before.
    pub fn apply_revocation(&mut self, revocation: &StewardCertRevocation) -> D1Result<bool> {
        let first = self.certs.apply_revocation(revocation)?;
        self.sync_certificates();
        Ok(first)
    }

    fn certificate_facts_changed(&mut self) {
        // Every list is judged again against the facts held: a checked list may now be void, and an unchecked one may now be
        // checkable.
        let guard = self.certs.read();
        let (certs, tag, max) = (&*guard, &self.tag, self.limits.max_writers);
        let mut dropped = Vec::new();
        for (body, held) in self.lists.iter_mut() {
            match held.list.standing(certs, tag, max) {
                Ok(s) => held.standing = s,
                Err(_) => dropped.push(body.clone()),
            }
        }
        for body in dropped {
            self.lists.remove(&body);
        }
        for (wire, list, age) in self.unchecked.take_all() {
            match list.standing(certs, tag, max) {
                // Still no certificate for its serial: keep it as it was.
                Ok(ListStanding::Pending) => {
                    self.unchecked.insert_aged(wire, list, age);
                }
                // Checked and verified: from here on it is one list per body, under the smallest signature.
                Ok(standing) => {
                    insert_checked(&mut self.lists, list, standing);
                }
                // The signature does not verify under any certificate held for its serial: it never counts.
                Err(_) => {}
            }
        }
        drop(guard);
        self.recompute_writers();
        self.recompute_all();
    }

    /// Hold a writer list.
    ///
    /// * A list that can never count (another realm or partition, a parse rule broken, a signature that fails under the
    ///   certificate it names) is an error and changes nothing.
    /// * A list whose certificate is held and which verifies is **checked**. A body is one list whatever its signature: the
    ///   smaller signature is the one kept, so that what a replica offers does not depend on arrival order.
    /// * A list whose certificate is not held cannot be checked. It is held **unchecked, under its full bytes**: a
    ///   second signature over the same body is a separate entry, never a merge, because neither can be told from the
    ///   other. Unchecked lists count for nothing, are never offered to a peer (a peer that holds the certificate offers the
    ///   checked list) and are not persisted. When the certificate arrives each is checked: the ones that verify become
    ///   checked lists and the rest are dropped.
    ///
    ///   Room is bounded, and **holding an unchecked list is best effort**: it is not a promise to keep it.
    ///   * **Per body** the [`MAX_UNCHECKED_PER_BODY`] smallest signatures are kept (so what is held for a body does not
    ///     depend on arrival order). A signature larger than all of them is refused ([`ListAdded::Full`]); and one that
    ///     is held is **displaced** when smaller signatures over the same body arrive later and fill the room. Which of
    ///     the signatures verifies is known only when the certificate is held.
    ///   * **Per serial** ([`MAX_UNCHECKED_PER_SERIAL`]) and **in all** ([`MAX_UNCHECKED_LISTS`]) the oldest are
    ///     **evicted** for the new one, so lists under a serial that is never issued cannot hold the room.
    ///   * Unchecked lists are **not persisted**: a restart loses every one.
    ///
    ///   The delivery contract that makes this safe: a certificate is delivered before the lists it signs, and a list that
    ///   was refused, displaced, evicted or lost is **offered again after its certificate is held**. A consumer that learns
    ///   a certificate re-fetches the lists that certificate signs (every epoch of each partition it follows) and offers
    ///   them again; nothing in the store asks for them.
    pub fn add_list(&mut self, list: &WriterList) -> D1Result<ListAdded> {
        self.sync_certificates();
        let body = list.identity();
        if let Some(held) = self.lists.get(&body) {
            if held.list.signature == list.signature {
                return Ok(ListAdded::AlreadyHeld);
            }
        }
        let standing = list.standing(&self.certs.read(), &self.tag, self.limits.max_writers)?;
        if standing == ListStanding::Pending {
            return Ok(self.hold_unchecked(list));
        }
        if insert_checked(&mut self.lists, list.clone(), standing) {
            if standing == ListStanding::Live {
                let newly = self.recompute_writers();
                self.drain(Seeds {
                    writers: newly,
                    ..Seeds::default()
                });
                self.refresh();
            }
            Ok(ListAdded::New)
        } else {
            Ok(ListAdded::AlreadyHeld)
        }
    }

    /// Hold a list whose certificate is not held, within the bounds of [`CasMutableStore::add_list`].
    fn hold_unchecked(&mut self, list: &WriterList) -> ListAdded {
        let wire = list.to_bytes();
        if self.unchecked.contains(&wire) {
            return ListAdded::AlreadyHeld;
        }
        let body = list.identity();
        let of_body: Vec<(Vec<u8>, [u8; 64])> = self
            .unchecked
            .lists
            .iter()
            .filter(|(_, (l, _))| l.identity() == body)
            .map(|(w, (l, _))| (w.clone(), l.signature))
            .collect();
        if of_body.len() >= self.limits.max_unchecked_per_body {
            let Some((largest_wire, largest)) = of_body.into_iter().max_by_key(|(_, sig)| *sig)
            else {
                return ListAdded::Full;
            };
            if list.signature > largest {
                return ListAdded::Full;
            }
            self.unchecked.remove(&largest_wire);
        }
        let serial = list.steward_cert_serial;
        while self
            .unchecked
            .lists
            .values()
            .filter(|(l, _)| l.steward_cert_serial == serial)
            .count()
            >= self.limits.max_unchecked_per_serial
        {
            let Some(oldest) = self.unchecked.oldest(|l| l.steward_cert_serial == serial) else {
                break;
            };
            self.unchecked.remove(&oldest);
        }
        while self.unchecked.len() >= self.limits.max_unchecked {
            let Some(oldest) = self.unchecked.oldest(|_| true) else {
                break;
            };
            self.unchecked.remove(&oldest);
        }
        self.unchecked.insert(wire, list.clone());
        ListAdded::New
    }

    /// A block, if `bytes` hash to `address` and parse as a block (of any partition: a record of this partition that names
    /// a block of another is judged against its header).
    fn parse_block(&self, address: &[u8; 32], bytes: &[u8]) -> Option<HeldBlock> {
        if blake3::hash(bytes).as_bytes() != address {
            return None;
        }
        let block = D1Block::from_canonical_bytes(bytes).ok()?;
        Some(HeldBlock {
            bytes: bytes.to_vec(),
            tag: block.tag,
            epoch: block.epoch_id,
        })
    }

    /// Hold block bytes offered under `address`, only if they hash to it, parse as a block, are for this partition **and a
    /// record that is held here names the address** (stored, unadmitted, or waiting for a fact). Bytes that do not hash to
    /// the address, or are for another partition, are [`BlockAdded::Discarded`]: a record that names `address` keeps
    /// waiting for the right ones. Bytes no held record names are [`BlockAdded::Unreferenced`]: nothing is stored, and the
    /// block is offered again with its record (see [`CasMutableStore::apply_with_block`]).
    pub fn add_block_bytes(&mut self, address: &[u8; 32], bytes: &[u8]) -> BlockAdded {
        self.sync_certificates();
        if self.blocks.contains_key(address) {
            return BlockAdded::Known;
        }
        let Some(block) = self.parse_block(address, bytes) else {
            return BlockAdded::Discarded;
        };
        if block.tag != self.tag {
            return BlockAdded::Discarded;
        }
        if !self.block_refs.contains_key(address) {
            return BlockAdded::Unreferenced;
        }
        // The block is held for waiting records only (a stored record's is already held): it must fit their byte bound.
        if bytes.len() > self.waiting_bytes {
            return BlockAdded::Discarded;
        }
        self.blocks.insert(*address, block);
        self.charge_block(address);
        self.drain(Seeds {
            blocks: vec![*address],
            ..Seeds::default()
        });
        self.refresh();
        BlockAdded::Held
    }

    /// [`CasMutableStore::add_block_bytes`] for a block canonical bytes of `block`.
    pub fn add_block(&mut self, block: &D1Block) -> BlockAdded {
        let bytes = block.to_canonical_bytes();
        let address = *blake3::hash(&bytes).as_bytes();
        self.add_block_bytes(&address, &bytes)
    }

    /// The canonical bytes of a held block.
    pub fn block_bytes(&self, address: &[u8; 32]) -> Option<&[u8]> {
        self.blocks.get(address).map(|b| b.bytes.as_slice())
    }

    /// Every block held, by address. Each is named by a record that is held.
    pub fn blocks(&self) -> impl Iterator<Item = (&[u8; 32], &[u8])> + '_ {
        self.blocks.iter().map(|(a, b)| (a, b.bytes.as_slice()))
    }

    /// A held record names `address`.
    fn hold(&mut self, address: &[u8; 32]) {
        *self.block_refs.entry(*address).or_insert(0) += 1;
    }

    /// A held record that named `address` is gone: the block goes with the last of them.
    fn release(&mut self, address: &[u8; 32]) {
        if let Some(n) = self.block_refs.get_mut(address) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.block_refs.remove(address);
                self.blocks.remove(address);
            }
        }
    }

    /// Move a staged block into the held ones. Returns whether it is newly held.
    fn take_staged(
        &mut self,
        address: &[u8; 32],
        staged: &mut BTreeMap<[u8; 32], HeldBlock>,
    ) -> bool {
        if self.blocks.contains_key(address) {
            return false;
        }
        match staged.remove(address) {
            // Only this partition's blocks are ever held.
            Some(b) if b.tag == self.tag => {
                self.blocks.insert(*address, b);
                self.charge_block(address);
                true
            }
            _ => false,
        }
    }

    /// The block at `address` has become held: charge its length to every waiting record that names it, whatever that record
    /// waits for and whichever way the block arrived, so that what is held for the waiting records never exceeds what the
    /// byte bound counts. The caller trims the buffer afterwards ([`CasMutableStore::trim_waiting`]).
    fn charge_block(&mut self, address: &[u8; 32]) {
        for hash in self.waiting.naming(address) {
            let Some(w) = self.waiting.records.get(&hash) else {
                continue;
            };
            let cost = self.waiting_cost(&w.record, &w.deps);
            self.waiting.set_cost(&hash, cost);
        }
    }

    /// Recompute the effective writer lists from the live lists. Returns the `(epoch, writer)` pairs the new view names
    /// that the old one did not.
    fn recompute_writers(&mut self) -> Vec<(u64, [u8; 32])> {
        let old = std::mem::take(&mut self.writers);
        self.writers = WriterView::build(
            self.lists
                .values()
                .filter(|h| h.standing == ListStanding::Live)
                .map(|h| &h.list),
            self.limits.max_writers,
        );
        for ks in self.keys.values_mut() {
            ks.dirty = true;
        }
        let mut newly = Vec::new();
        for (epoch, now) in &self.writers.by_epoch {
            let before = old.by_epoch.get(epoch);
            for w in now {
                if !before.is_some_and(|b| b.contains(w)) {
                    newly.push((*epoch, *w));
                }
            }
        }
        newly
    }

    // ---- records -------------------------------------------------------------------------------------------------

    /// Offer a record. It is stored only if admission says so (see the module docs); a record that waits is not stored and
    /// is held in the local buffer if there is room (the buffer is bounded for the whole store, and a record that waits
    /// takes no per-key state). An admitted record also admits whatever was waiting only for it.
    pub fn apply(&mut self, r: CasUpdate) -> ApplyOutcome {
        self.apply_staged(r, BTreeMap::new())
    }

    /// Offer a record together with the bytes of the block it names. The block is held only if the record is: stored, or
    /// kept in the buffer. Bytes that do not hash to the record's `target_block_hash`, do not parse, or are for another
    /// partition are ignored, and the record waits for the right ones.
    pub fn apply_with_block(&mut self, r: CasUpdate, block_bytes: &[u8]) -> ApplyOutcome {
        let address = r.target_block_hash;
        let mut staged = BTreeMap::new();
        if let Some(b) = self.parse_block(&address, block_bytes) {
            staged.insert(address, b);
        }
        self.apply_staged(r, staged)
    }

    fn apply_staged(
        &mut self,
        r: CasUpdate,
        mut staged: BTreeMap<[u8; 32], HeldBlock>,
    ) -> ApplyOutcome {
        self.sync_certificates();
        let hash = r.record_hash();
        let key = r.key_id;
        if self
            .keys
            .get(&key)
            .is_some_and(|ks| ks.stored.contains_key(&hash))
        {
            return ApplyOutcome::Known;
        }
        if r.validate().is_err() {
            return ApplyOutcome::Invalid(InvalidReason::Malformed);
        }
        if r.verify().is_err() {
            return ApplyOutcome::Invalid(InvalidReason::Signature);
        }
        let target = r.target_block_hash;
        let was_waiting = self.waiting.contains(&hash);
        let was_unadmitted = self
            .keys
            .get(&key)
            .is_some_and(|ks| ks.unadmitted.contains_key(&hash));
        let empty = BTreeMap::new();
        let verdict = self
            .rule(&staged)
            .check(&r, self.keys.get(&key).map_or(&empty, |ks| &ks.stored));
        match verdict {
            Verdict::Ok => {
                // It was held (waiting, unadmitted) or it is new; either way it is now stored.
                if was_waiting {
                    self.waiting.remove(&hash);
                } else if was_unadmitted {
                    if let Some(ks) = self.keys.get_mut(&key) {
                        ks.unadmitted.remove(&hash);
                    }
                } else {
                    self.hold(&target);
                }
                let block_is_new = self.take_staged(&target, &mut staged);
                let ks = self.keys.entry(key).or_default();
                ks.stored.insert(hash, r);
                ks.dirty = true;
                self.drain(Seeds {
                    stored: vec![(key, hash)],
                    blocks: if block_is_new { vec![target] } else { vec![] },
                    ..Seeds::default()
                });
                self.refresh();
                ApplyOutcome::Applied
            }
            Verdict::Wait(deps) => {
                let block_len = self
                    .blocks
                    .get(&target)
                    .or_else(|| staged.get(&target))
                    .map_or(0, |b| b.bytes.len());
                let cost = r.to_bytes().len() + block_len;
                let held = if was_waiting {
                    self.waiting.reindex(&hash, deps.clone(), cost);
                    true
                } else if !was_unadmitted && self.can_keep(cost) {
                    self.hold(&target);
                    self.waiting.insert(hash, r, deps.clone(), cost);
                    true
                } else {
                    false
                };
                if held && self.take_staged(&target, &mut staged) {
                    // Other waiting records may have been waiting for this block.
                    self.drain(Seeds {
                        blocks: vec![target],
                        ..Seeds::default()
                    });
                    self.refresh();
                }
                // The oldest waiting records make room for it.
                self.trim_waiting();
                ApplyOutcome::Waiting(deps)
            }
            Verdict::Bad(why) => {
                if was_waiting {
                    self.waiting.remove(&hash);
                    self.release(&target);
                } else if was_unadmitted {
                    if let Some(ks) = self.keys.get_mut(&key) {
                        ks.unadmitted.remove(&hash);
                    }
                    self.release(&target);
                    self.forget_empty_key(&key);
                }
                ApplyOutcome::Invalid(why)
            }
        }
    }

    /// What a waiting record costs the byte bound now: its wire length and the length of the block held for it. A block
    /// that several waiting records name is charged to each of them, so the sum is never less than what is held.
    fn waiting_cost(&self, r: &CasUpdate, _deps: &[Dependency]) -> usize {
        let block_len = self
            .blocks
            .get(&r.target_block_hash)
            .map_or(0, |b| b.bytes.len());
        r.to_bytes().len() + block_len
    }

    /// Whether a record costing `cost` can be kept in the buffer at all: some room is allowed, and the record alone is
    /// within the byte bound (the others are dropped for it by [`CasMutableStore::trim_waiting`], not for one that could
    /// never fit).
    fn can_keep(&self, cost: usize) -> bool {
        self.waiting_capacity > 0 && cost <= self.waiting_bytes
    }

    /// Drop the oldest waiting records until the buffer is within both bounds again (a block that arrived raised the cost of
    /// the records that wait for it).
    fn trim_waiting(&mut self) {
        while self.waiting.len() > self.waiting_capacity || self.waiting.bytes > self.waiting_bytes
        {
            let Some(oldest) = self.waiting.oldest() else {
                break;
            };
            if let Some(record) = self.waiting.remove(&oldest) {
                self.release(&record.target_block_hash);
            }
        }
    }

    fn forget_empty_key(&mut self, key: &[u8; KEY_ID_LEN]) {
        if self
            .keys
            .get(key)
            .is_some_and(|ks| ks.stored.is_empty() && ks.unadmitted.is_empty())
        {
            self.keys.remove(key);
        }
    }

    /// Admit what the facts in `seeds` can unblock, and what that unblocks in turn, until nothing more is. Only the records
    /// that wait for one of those facts are looked at again: a record that waits for a parent, a block or a listed writer
    /// that did not just arrive is not touched.
    fn drain(&mut self, mut seeds: Seeds) {
        let no_blocks = BTreeMap::new();
        let no_records = BTreeMap::new();
        loop {
            // The waiting records these facts can unblock, and the keys whose unadmitted records may return.
            let mut look: BTreeSet<[u8; 32]> = BTreeSet::new();
            let mut unadmitted_keys: BTreeSet<[u8; KEY_ID_LEN]> = BTreeSet::new();
            for (key, hash) in &seeds.stored {
                if let Some(set) = self.waiting.by_parent.get(hash) {
                    look.extend(set.iter().copied());
                }
                unadmitted_keys.insert(*key);
            }
            for address in &seeds.blocks {
                if let Some(set) = self.waiting.by_block.get(address) {
                    look.extend(set.iter().copied());
                }
            }
            for pair in &seeds.writers {
                if let Some(set) = self.waiting.by_writer.get(pair) {
                    look.extend(set.iter().copied());
                }
            }
            if !seeds.writers.is_empty() {
                unadmitted_keys.extend(self.keys.keys().copied());
            }
            let mut next = Seeds::default();
            for hash in look {
                let Some(w) = self.waiting.records.get(&hash) else {
                    continue;
                };
                self.examined += 1;
                let (key, target) = (w.record.key_id, w.record.target_block_hash);
                let verdict = self.rule(&no_blocks).check(
                    &w.record,
                    self.keys.get(&key).map_or(&no_records, |ks| &ks.stored),
                );
                match verdict {
                    Verdict::Ok => {
                        if let Some(record) = self.waiting.remove(&hash) {
                            let ks = self.keys.entry(key).or_default();
                            ks.stored.insert(hash, record);
                            ks.dirty = true;
                            next.stored.push((key, hash));
                        }
                    }
                    Verdict::Wait(deps) => {
                        let cost = self
                            .waiting
                            .records
                            .get(&hash)
                            .map_or(0, |w| self.waiting_cost(&w.record, &deps));
                        self.waiting.reindex(&hash, deps, cost);
                    }
                    Verdict::Bad(_) => {
                        self.waiting.remove(&hash);
                        self.release(&target);
                    }
                }
            }
            for key in unadmitted_keys {
                self.return_unadmitted(&key, &mut next);
            }
            self.trim_waiting();
            if next.stored.is_empty() {
                return;
            }
            seeds = next;
        }
    }

    /// Admit the unadmitted records of `key` that the lists and stored records now authorise.
    fn return_unadmitted(&mut self, key: &[u8; KEY_ID_LEN], next: &mut Seeds) {
        let Some(ks) = self.keys.get_mut(key) else {
            return;
        };
        if ks.unadmitted.is_empty() {
            return;
        }
        let todo: Vec<Pending> = std::mem::take(&mut ks.unadmitted)
            .into_iter()
            .map(|(h, r)| lift(h, r, true))
            .collect();
        self.examined += todo.len() as u64;
        let empty = BTreeMap::new();
        let Self {
            tag,
            writers,
            blocks,
            keys,
            ..
        } = self;
        let rule = Rule {
            tag,
            writers,
            blocks,
            staged: &empty,
        };
        let Some(ks) = keys.get_mut(key) else {
            return;
        };
        let before: BTreeSet<[u8; 32]> = ks.stored.keys().copied().collect();
        let mut bad = Vec::new();
        let left = admit_fixpoint(&rule, &mut ks.stored, todo, &mut bad);
        for (p, _) in left {
            ks.unadmitted.insert(p.hash, p.record);
        }
        for h in ks.stored.keys().filter(|h| !before.contains(*h)) {
            next.stored.push((*key, *h));
            ks.dirty = true;
        }
        // A record that was stored once cannot become invalid.
        debug_assert!(bad.is_empty());
    }

    /// Recompute the stored set of every key from every record held (stored, unadmitted and waiting), against the lists now
    /// live. Records that leave the stored set are kept as unadmitted; waiting records stay waiting.
    fn recompute_all(&mut self) {
        let mut by_key: BTreeMap<[u8; KEY_ID_LEN], Vec<Pending>> = BTreeMap::new();
        for (key, ks) in self.keys.iter_mut() {
            let todo = by_key.entry(*key).or_default();
            todo.extend(
                std::mem::take(&mut ks.stored)
                    .into_iter()
                    .map(|(h, r)| lift(h, r, true)),
            );
            todo.extend(
                std::mem::take(&mut ks.unadmitted)
                    .into_iter()
                    .map(|(h, r)| lift(h, r, true)),
            );
        }
        for (h, r, age) in self.waiting.take_all() {
            let mut p = lift(h, r, false);
            p.age = age;
            by_key.entry(p.record.key_id).or_default().push(p);
        }
        self.examined += by_key.values().map(|v| v.len() as u64).sum::<u64>();
        let empty = BTreeMap::new();
        let mut gone: Vec<[u8; 32]> = Vec::new();
        for (key, todo) in by_key {
            let targets: BTreeMap<[u8; 32], [u8; 32]> = todo
                .iter()
                .map(|p| (p.hash, p.record.target_block_hash))
                .collect();
            let mut stored = BTreeMap::new();
            let mut bad = Vec::new();
            let left = admit_fixpoint(&self.rule(&empty), &mut stored, todo, &mut bad);
            gone.extend(bad.iter().map(|(h, _)| targets[h]));
            {
                let ks = self.keys.entry(key).or_default();
                ks.stored = stored;
                ks.dirty = true;
            }
            for (p, deps) in left {
                if p.retain {
                    if let Some(ks) = self.keys.get_mut(&key) {
                        ks.unadmitted.insert(p.hash, p.record);
                    }
                } else {
                    let cost = self.waiting_cost(&p.record, &deps);
                    self.waiting
                        .insert_aged(p.hash, p.record, deps, p.age, cost);
                }
            }
        }
        for target in gone {
            self.release(&target);
        }
        self.keys
            .retain(|_, ks| !ks.stored.is_empty() || !ks.unadmitted.is_empty());
        self.refresh();
    }

    /// Recompute the derived view of every key whose stored set or writers changed.
    fn refresh(&mut self) {
        let (writers, limits) = (&self.writers, self.limits);
        for ks in self.keys.values_mut() {
            if ks.dirty {
                ks.view = compute_view(writers, limits, &ks.stored);
                ks.dirty = false;
            }
        }
    }

    // ---- replication ---------------------------------------------------------------------------------------------

    /// Everything this replica offers a peer: certificates, revocations, checked lists, the whole stored set and the blocks
    /// that stored records name. Never the waiting buffer, the unadmitted records, the unchecked lists or a block no stored
    /// record names.
    pub fn offered_facts(&self) -> FactSet {
        let mut facts = self.facts_without_records();
        facts.records = self
            .keys
            .values()
            .flat_map(|ks| ks.stored.values().cloned())
            .collect();
        facts.blocks = self.blocks_named_by(self.keys.values().flat_map(|ks| ks.stored.values()));
        facts
    }

    /// Everything to persist: the same, plus the records that left the stored set when a certificate was revoked (with
    /// their blocks). Loading it rebuilds the stored set from the facts; no "admitted" flag is
    /// persisted.
    pub fn persisted_facts(&self) -> FactSet {
        let mut facts = self.offered_facts();
        let unadmitted: Vec<&CasUpdate> = self
            .keys
            .values()
            .flat_map(|ks| ks.unadmitted.values())
            .collect();
        let mut blocks: BTreeMap<[u8; 32], Vec<u8>> = facts.blocks.drain(..).collect();
        blocks.extend(self.blocks_named_by(unadmitted.iter().copied()));
        facts.blocks = blocks.into_iter().collect();
        facts.records.extend(unadmitted.into_iter().cloned());
        facts
    }

    /// The held blocks that `records` name, by address.
    fn blocks_named_by<'a>(
        &self,
        records: impl Iterator<Item = &'a CasUpdate>,
    ) -> Vec<([u8; 32], Vec<u8>)> {
        let mut out: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();
        for r in records {
            if let Some(b) = self.blocks.get(&r.target_block_hash) {
                out.insert(r.target_block_hash, b.bytes.clone());
            }
        }
        out.into_iter().collect()
    }

    fn facts_without_records(&self) -> FactSet {
        // One guard for both: a second read of the shared facts while the first is held can wait behind a writer that is
        // itself waiting for the first.
        let certs = self.certs.read();
        let lists = if certs.generation() == self.certs_seen {
            self.lists.values().map(|h| h.list.clone()).collect()
        } else {
            // The certificates offered are the replica's current ones, which may include some that this store has not taken
            // into account: the lists it offers are judged against the same facts, so a peer that is given a certificate is
            // given the lists that waited for it, and not the ones that do not verify under it.
            let mut current = self.lists.clone();
            for (list, _) in self.unchecked.lists.values() {
                if let Ok(standing @ (ListStanding::Live | ListStanding::Void)) =
                    list.standing(&certs, &self.tag, self.limits.max_writers)
                {
                    insert_checked(&mut current, list.clone(), standing);
                }
            }
            current.values().map(|h| h.list.clone()).collect()
        };
        FactSet {
            certificates: certs.certificates().cloned().collect(),
            revocations: certs.revocations().cloned().collect(),
            lists,
            blocks: Vec::new(),
            records: Vec::new(),
        }
    }

    /// Take everything `peer` offers: its certificates, revocations and lists first, then its whole stored set (with the
    /// blocks they name) as one batch whose admission is computed at once and committed together. Ascending `rev` is a
    /// valid order for the batch. An offered record that is invalid, and any that depends on it, is reported and not stored;
    /// one that waits for a fact this replica lacks is not stored and counted as waiting (the peer still holds it). A block
    /// is held only if a record that is stored here names it.
    pub fn sync_from(&mut self, peer: &CasMutableStore) -> SyncReport {
        self.import(peer.offered_facts(), false)
    }

    /// Load the facts this replica persisted ([`CasMutableStore::persisted_facts`]) into this store, for a restart. The
    /// facts are taken in as live ingestion takes them: certificates, revocations and lists are checked against the pinned
    /// root, every record must parse and carry a valid signature and be for this partition, every block must hash to its
    /// address and be for this partition, and the stored set, the floor, the heads and the conflicts are computed from the
    /// facts alone. Loading the set a store persisted into an empty store with the same tag gives the same stored set (and
    /// the records that a certificate's revocation took out of it are out of it again). A fact that does not pass is
    /// reported in the [`SyncReport`] and not held, and a record that waits for a fact the set does not hold is kept as
    /// unadmitted, as it was.
    ///
    /// The set is **bounded**: more than [`MAX_PERSISTED_RECORDS`] records, [`MAX_PERSISTED_BLOCK_BYTES`] bytes of blocks, or
    /// [`MAX_PERSISTED_STEWARD_FACTS`] certificates, revocations or lists is [`D1Error::TooLarge`], and nothing is loaded.
    /// Facts that came from the network are offered through [`CasMutableStore::sync_from`] instead: it keeps no record that
    /// waits.
    ///
    /// **A rollback of the persisted storage is a rollback of the replica.** The facts are signed, and each is checked, but
    /// nothing in a set says that it is the latest one: an older, validly signed set loads, and the facts it lacks (a
    /// revocation, a newer writer list, later records) are lacking until the next sync brings them. The freshness rule still
    /// holds meanwhile: a replica that lacks the newer lists has an older floor, and reads and writes with a newer ledger
    /// floor fail closed ([`D1Error::StaleFloor`]). Keep the persisted set where the device's other protected state is.
    pub fn load_persisted_facts(&mut self, facts: FactSet) -> D1Result<SyncReport> {
        self.load_persisted_facts_within(
            facts,
            MAX_PERSISTED_RECORDS,
            MAX_PERSISTED_BLOCK_BYTES,
            MAX_PERSISTED_STEWARD_FACTS,
        )
    }

    /// [`CasMutableStore::load_persisted_facts`] with the bounds as arguments, so that the checks can be tested with a few
    /// bytes.
    pub(crate) fn load_persisted_facts_within(
        &mut self,
        facts: FactSet,
        max_records: usize,
        max_block_bytes: usize,
        max_steward_facts: usize,
    ) -> D1Result<SyncReport> {
        let too_large = |what: &str, n: usize, max: usize| {
            Err(D1Error::TooLarge(format!(
                "{n} {what} in a set of persisted facts (at most {max})"
            )))
        };
        if facts.records.len() > max_records {
            return too_large("records", facts.records.len(), max_records);
        }
        for (what, n) in [
            ("certificates", facts.certificates.len()),
            ("revocations", facts.revocations.len()),
            ("writer lists", facts.lists.len()),
        ] {
            if n > max_steward_facts {
                return too_large(what, n, max_steward_facts);
            }
        }
        let bytes = facts
            .blocks
            .iter()
            .fold(0usize, |t, (_, b)| t.saturating_add(b.len()));
        if bytes > max_block_bytes {
            return too_large("bytes of blocks", bytes, max_block_bytes);
        }
        Ok(self.import_facts(facts))
    }

    /// As [`CasMutableStore::sync_from`], for the facts this replica persisted itself
    /// ([`CasMutableStore::persisted_facts`]): the rebuilt store has the same stored set, and the records that were
    /// unadmitted are unadmitted again. **Not for facts that came from the network**: a record that waits is kept as
    /// unadmitted without a bound, and the buffer's bound does not apply. It is crate-private for that reason; the public
    /// way in is [`CasMutableStore::load_persisted_facts`], which bounds the set first.
    pub(crate) fn import_facts(&mut self, facts: FactSet) -> SyncReport {
        self.import(facts, true)
    }

    fn import(&mut self, facts: FactSet, retain_waiting: bool) -> SyncReport {
        self.sync_certificates();
        for c in &facts.certificates {
            let _ = self.add_certificate(c);
        }
        for r in &facts.revocations {
            let _ = self.apply_revocation(r);
        }
        for l in &facts.lists {
            let _ = self.add_list(l);
        }
        // Blocks offered with the records: usable by this batch, held only if a record that is held names them.
        let mut staged: BTreeMap<[u8; 32], HeldBlock> = BTreeMap::new();
        for (address, bytes) in &facts.blocks {
            if !self.blocks.contains_key(address) {
                if let Some(b) = self.parse_block(address, bytes) {
                    staged.insert(*address, b);
                }
            }
        }
        let mut report = SyncReport::default();
        let mut batches: BTreeMap<[u8; KEY_ID_LEN], Vec<Pending>> = BTreeMap::new();
        for r in facts.records {
            let hash = r.record_hash();
            if self
                .keys
                .get(&r.key_id)
                .is_some_and(|ks| ks.stored.contains_key(&hash))
            {
                continue;
            }
            if r.validate().is_err() {
                report.invalid.push((hash, InvalidReason::Malformed));
            } else if r.verify().is_err() {
                report.invalid.push((hash, InvalidReason::Signature));
            } else {
                batches
                    .entry(r.key_id)
                    .or_default()
                    .push(lift(hash, r, false));
            }
        }
        let mut seeds = Seeds::default();
        for (key, todo) in batches {
            let targets: BTreeMap<[u8; 32], [u8; 32]> = todo
                .iter()
                .map(|p| (p.hash, p.record.target_block_hash))
                .collect();
            let mut stored = self
                .keys
                .get_mut(&key)
                .map(|ks| std::mem::take(&mut ks.stored))
                .unwrap_or_default();
            let before: BTreeSet<[u8; 32]> = stored.keys().copied().collect();
            let invalid_before = report.invalid.len();
            let left = admit_fixpoint(&self.rule(&staged), &mut stored, todo, &mut report.invalid);
            let admitted: Vec<[u8; 32]> = stored
                .keys()
                .filter(|h| !before.contains(*h))
                .copied()
                .collect();
            report.applied += admitted.len();
            let ks = self.keys.entry(key).or_default();
            ks.stored = stored;
            ks.dirty = true;
            // A record that was waiting or unadmitted is now stored; a new one starts to be held.
            let mut moved: Vec<[u8; 32]> = Vec::new();
            for h in &admitted {
                if self.waiting.remove(h).is_some() {
                    continue;
                }
                let was_unadmitted = self
                    .keys
                    .get_mut(&key)
                    .is_some_and(|ks| ks.unadmitted.remove(h).is_some());
                if !was_unadmitted {
                    moved.push(targets[h]);
                }
            }
            for target in moved {
                self.hold(&target);
            }
            for h in &admitted {
                if self.take_staged(&targets[h], &mut staged) {
                    seeds.blocks.push(targets[h]);
                }
                seeds.stored.push((key, *h));
            }
            // An invalid record that was waiting or unadmitted is no longer held.
            let bad: Vec<[u8; 32]> = report.invalid[invalid_before..]
                .iter()
                .map(|(h, _)| *h)
                .collect();
            for h in bad {
                let gone = self.waiting.remove(&h).is_some()
                    || self
                        .keys
                        .get_mut(&key)
                        .is_some_and(|ks| ks.unadmitted.remove(&h).is_some());
                if gone {
                    self.release(&targets[&h]);
                }
            }
            report.waiting += left.len();
            for (p, deps) in left {
                if self.waiting.contains(&p.hash) {
                    // Still waiting, now for these facts.
                    let cost = self.waiting_cost(&p.record, &deps);
                    self.waiting.reindex(&p.hash, deps, cost);
                } else if retain_waiting {
                    let was_unadmitted = self
                        .keys
                        .get(&key)
                        .is_some_and(|ks| ks.unadmitted.contains_key(&p.hash));
                    if !was_unadmitted {
                        self.hold(&targets[&p.hash]);
                        self.take_staged(&targets[&p.hash], &mut staged);
                    }
                    if let Some(ks) = self.keys.get_mut(&key) {
                        ks.unadmitted.insert(p.hash, p.record);
                    }
                }
            }
            self.forget_empty_key(&key);
        }
        // A block that a record held here names, offered or not by a record of the batch, is now held.
        let named: Vec<[u8; 32]> = staged
            .keys()
            .filter(|a| self.block_refs.contains_key(*a))
            .copied()
            .collect();
        for address in named {
            // A block no waiting record can afford is not held for one (the records that name it are offered again with it).
            if !self.blocks.contains_key(&address)
                && staged
                    .get(&address)
                    .is_some_and(|b| b.bytes.len() > self.waiting_bytes)
            {
                staged.remove(&address);
                continue;
            }
            if self.take_staged(&address, &mut staged) {
                seeds.blocks.push(address);
            }
        }
        self.drain(seeds);
        self.refresh();
        report
    }

    // ---- answers -------------------------------------------------------------------------------------------------

    /// The floor: the highest epoch with a live list on an unbroken chain from epoch 1. `None` while there is none, which
    /// means nothing can be stored and no key has a head; it never means "everything is current".
    pub fn floor(&self) -> Option<u64> {
        (self.writers.floor > 0).then_some(self.writers.floor)
    }

    /// The writers the live lists name for `epoch` (up to the floor), if there are any.
    pub fn writers_at(&self, epoch: u64) -> Option<&BTreeSet<[u8; 32]>> {
        self.writers.by_epoch.get(&epoch)
    }

    /// The writers eligible now: on the list for the floor and never removed.
    pub fn eligible_writers(&self) -> &BTreeSet<[u8; 32]> {
        &self.writers.eligible
    }

    /// Writers that were on a list and are absent from a later one.
    pub fn removed_writers(&self) -> &BTreeSet<[u8; 32]> {
        &self.writers.removed
    }

    /// Some epoch's union of live lists holds more writers than the limit: a fault in what the steward signed. Reported,
    /// never a reason to refuse anything.
    pub fn steward_fault(&self) -> bool {
        self.writers.fault
    }

    /// The keys that have at least one record stored or unadmitted. A record that only waits makes no key.
    pub fn key_ids(&self) -> impl Iterator<Item = &[u8; KEY_ID_LEN]> + '_ {
        self.keys.keys()
    }

    /// The head of `key_id`, if any record is eligible.
    pub fn head(&self, key_id: &[u8; KEY_ID_LEN]) -> Option<CasHead> {
        let ks = self.keys.get(key_id)?;
        let h = ks.view.head?;
        Some(CasHead::of(h, &ks.stored[&h]))
    }

    /// The record at the head of `key_id`.
    pub fn head_record(&self, key_id: &[u8; KEY_ID_LEN]) -> Option<&CasUpdate> {
        let ks = self.keys.get(key_id)?;
        ks.stored.get(&ks.view.head?)
    }

    /// The conflicts of `key_id` (candidates other than the head), in ascending hash order.
    pub fn conflicts(&self, key_id: &[u8; KEY_ID_LEN]) -> Vec<[u8; 32]> {
        self.keys
            .get(key_id)
            .map(|ks| ks.view.conflicts.clone())
            .unwrap_or_default()
    }

    pub fn status(&self, key_id: &[u8; KEY_ID_LEN]) -> HeadStatus {
        self.keys
            .get(key_id)
            .map(|ks| ks.view.status)
            .unwrap_or_default()
    }

    /// Writers over the fork limit on `key_id`.
    pub fn banned(&self, key_id: &[u8; KEY_ID_LEN]) -> BTreeSet<[u8; 32]> {
        self.keys
            .get(key_id)
            .map(|ks| ks.view.banned.clone())
            .unwrap_or_default()
    }

    /// Stored records of `key_id` nothing builds on that are not eligible.
    pub fn orphans(&self, key_id: &[u8; KEY_ID_LEN]) -> BTreeSet<[u8; 32]> {
        self.keys
            .get(key_id)
            .map(|ks| ks.view.orphans.clone())
            .unwrap_or_default()
    }

    /// A stored record of `key_id`.
    pub fn record(&self, key_id: &[u8; KEY_ID_LEN], hash: &[u8; 32]) -> Option<&CasUpdate> {
        self.keys.get(key_id)?.stored.get(hash)
    }

    /// Every stored record of `key_id`, in ascending hash order.
    pub fn stored(&self, key_id: &[u8; KEY_ID_LEN]) -> impl Iterator<Item = &CasUpdate> + '_ {
        self.keys
            .get(key_id)
            .into_iter()
            .flat_map(|ks| ks.stored.values())
    }

    /// Records of `key_id` that left the stored set when a certificate revocation voided the lists that authorised them.
    pub fn unadmitted(&self, key_id: &[u8; KEY_ID_LEN]) -> impl Iterator<Item = &CasUpdate> + '_ {
        self.keys
            .get(key_id)
            .into_iter()
            .flat_map(|ks| ks.unadmitted.values())
    }

    /// How many lists are held unchecked (their certificate is not held), over all bodies.
    pub fn unchecked_lists_len(&self) -> usize {
        self.unchecked.len()
    }

    /// How many waiting and unadmitted records have been looked at again since the store was made: what the facts that
    /// arrived had to examine. A new fact examines only the records that wait for it.
    #[cfg_attr(not(test), allow(dead_code))] // a measure for tests
    pub(crate) fn examined(&self) -> u64 {
        self.examined
    }

    /// How many entries the index of waiting records holds: one for each fact each waiting record waits for (a measure for
    /// tests: a record that leaves the buffer leaves nothing behind).
    #[cfg(test)]
    pub(crate) fn waiting_index_len(&self) -> usize {
        let w = &self.waiting;
        w.by_parent.values().map(BTreeSet::len).sum::<usize>()
            + w.by_block.values().map(BTreeSet::len).sum::<usize>()
            + w.by_writer.values().map(BTreeSet::len).sum::<usize>()
    }

    /// How many entries the index of the blocks the waiting records name holds: one for each waiting record (a measure for
    /// tests).
    #[cfg(test)]
    pub(crate) fn waiting_target_index_len(&self) -> usize {
        self.waiting
            .by_target
            .values()
            .map(BTreeSet::len)
            .sum::<usize>()
    }

    /// What the waiting records cost the byte bound now (a measure for tests).
    #[cfg(test)]
    pub(crate) fn waiting_cost_total(&self) -> usize {
        self.waiting.bytes
    }

    /// How many records wait in the local buffer (for the whole store).
    pub fn waiting_len(&self) -> usize {
        self.waiting.len()
    }

    /// Everything observable about `key_id` on this replica, for comparing replicas.
    pub fn snapshot(&self, key_id: &[u8; KEY_ID_LEN]) -> Snapshot {
        let empty = KeyRecords::default();
        let ks = self.keys.get(key_id).unwrap_or(&empty);
        let mut steward_facts: BTreeSet<Vec<u8>> = BTreeSet::new();
        for held in self.lists.values() {
            steward_facts.insert([&b"L"[..], &held.list.to_bytes()].concat());
        }
        for wire in self.unchecked.lists.keys() {
            steward_facts.insert([&b"L"[..], wire].concat());
        }
        let certs = self.certs.read();
        for c in certs.certificates() {
            steward_facts.insert([&b"C"[..], &c.to_bytes()].concat());
        }
        for r in certs.revocations() {
            steward_facts.insert([&b"R"[..], &r.to_bytes()].concat());
        }
        Snapshot {
            stored: ks.stored.keys().copied().collect(),
            steward_facts,
            floor: self.writers.floor,
            head: ks.view.head,
            conflicts: ks.view.conflicts.iter().copied().collect(),
            status: ks.view.status,
            banned: ks.view.banned.clone(),
            orphans: ks.view.orphans.clone(),
            steward_fault: self.writers.fault,
        }
    }

    // ---- reading side --------------------------------------------------------------------------------------------

    /// Whether the newest ledger floor the caller holds is fresh enough to rely on: it is for this partition, it is no
    /// older than the window (24 hours, or 7 days when `at_home`; the boundary is inclusive) and this replica holds a live
    /// list for the epoch it names.
    pub fn floor_is_fresh(&self, floor: &EpochFloor, now: u64, at_home: bool) -> bool {
        let max_age = if at_home {
            MAX_AGE_HOME_SECS
        } else {
            MAX_AGE_AWAY_SECS
        };
        floor.tag == self.tag
            && now.saturating_sub(floor.issued_at) <= max_age
            && self.writers.floor >= floor.epoch
            // A fact about a certificate that this store has not taken into account yet may have voided a list: fail closed.
            && !self.needs_certificate_sync()
    }

    /// What a reader may rely on for `key_id`: `Stale` when [`CasMutableStore::floor_is_fresh`] is false, else the head's
    /// status. Callers fail closed on `Stale`.
    pub fn read_status(
        &self,
        key_id: &[u8; KEY_ID_LEN],
        floor: &EpochFloor,
        now: u64,
        at_home: bool,
    ) -> ReadStatus {
        if !self.floor_is_fresh(floor, now, at_home) {
            return ReadStatus::Stale;
        }
        match self.status(key_id) {
            HeadStatus::None => ReadStatus::None,
            HeadStatus::Current => ReadStatus::Current,
            HeadStatus::BelowFloor => ReadStatus::BelowFloor,
        }
    }

    // ---- operations of a writing device --------------------------------------------------------------------------

    /// A writer's own newest record on `key_id`: highest `wseq`, lowest hash on a tie.
    fn own_latest(
        &self,
        key_id: &[u8; KEY_ID_LEN],
        writer: &[u8; 32],
    ) -> Option<([u8; 32], &CasUpdate)> {
        self.keys
            .get(key_id)?
            .stored
            .iter()
            .filter(|(_, r)| r.writer_pub == *writer)
            .min_by_key(|(h, r)| (Reverse(r.wseq), **h))
            .map(|(h, r)| (*h, r))
    }

    /// Check that `writer` may write `key_id` here and now, and what the new record's numbers and parents would be.
    fn plan_write(
        &self,
        writer: &[u8; 32],
        key_id: &[u8; KEY_ID_LEN],
        extra_parents: &[[u8; 32]],
        block: &D1Block,
    ) -> D1Result<(u64, u64, u64, Vec<[u8; 32]>)> {
        let floor = self.writers.floor;
        if !self.writers.eligible.contains(writer) {
            return Err(D1Error::NotAWriter);
        }
        if self
            .keys
            .get(key_id)
            .is_some_and(|ks| ks.view.banned.contains(writer))
        {
            return Err(D1Error::WriterBanned);
        }
        if block.tag != self.tag || block.epoch_id != floor {
            return Err(D1Error::InvalidPartition(format!(
                "the block must be sealed for this partition at the floor epoch {floor}"
            )));
        }
        let own = self.own_latest(key_id, writer);
        let wseq = match &own {
            Some((_, r)) => r.wseq.checked_add(1).ok_or(D1Error::RevOverflow)?,
            None => 1,
        };
        let mut parents: BTreeSet<[u8; 32]> = extra_parents.iter().copied().collect();
        if let Some(h) = self.keys.get(key_id).and_then(|ks| ks.view.head) {
            parents.insert(h);
        }
        if let Some((h, _)) = &own {
            parents.insert(*h);
        }
        if parents.len() > MAX_PARENTS {
            return Err(D1Error::TooLarge(format!(
                "a record names at most {MAX_PARENTS} parents"
            )));
        }
        let stored = self.keys.get(key_id).map(|ks| &ks.stored);
        let highest = parents
            .iter()
            .map(|p| stored.and_then(|s| s.get(p)).map_or(0, |r| r.rev))
            .max();
        let rev = match highest {
            None => 1,
            Some(m) => m.checked_add(1).ok_or(D1Error::RevOverflow)?,
        };
        Ok((rev, floor, wseq, parents.into_iter().collect()))
    }

    /// Write a new value for `key_id` as `writer` and store it, for the crate's tests of the rule: a record whose parents
    /// are the head and the writer's own newest record, at the floor epoch, with `block` as its value. **No path outside
    /// the crate signs without the device's counter**: a device signs through [`super::outbox::Outbox`], which makes the
    /// counter and the signed record durable before the record is stored or handed out.
    #[cfg(test)]
    pub(crate) fn write(
        &mut self,
        writer: &WriterKey,
        key_id: [u8; KEY_ID_LEN],
        block: &D1Block,
    ) -> D1Result<CasUpdate> {
        self.write_merging(writer, key_id, &[], block)
    }

    /// Settle conflicts, for the crate's tests of the rule: a merge record whose parents are the head, the `chosen`
    /// conflicts and the writer's own newest record.
    #[cfg(test)]
    pub(crate) fn resolve_conflict(
        &mut self,
        writer: &WriterKey,
        key_id: [u8; KEY_ID_LEN],
        chosen: &[[u8; 32]],
        block: &D1Block,
    ) -> D1Result<CasUpdate> {
        self.check_chosen(&key_id, chosen)?;
        self.write_merging(writer, key_id, chosen, block)
    }

    /// Whether `chosen` is a non-empty set of the conflicts `key_id` has now ([`D1Error::ConflictNotFound`] otherwise).
    pub(crate) fn check_chosen(
        &self,
        key_id: &[u8; KEY_ID_LEN],
        chosen: &[[u8; 32]],
    ) -> D1Result<()> {
        let current = self.conflicts(key_id);
        if chosen.is_empty() || !chosen.iter().all(|c| current.contains(c)) {
            return Err(D1Error::ConflictNotFound);
        }
        Ok(())
    }

    #[cfg(test)]
    fn write_merging(
        &mut self,
        writer: &WriterKey,
        key_id: [u8; KEY_ID_LEN],
        extra_parents: &[[u8; 32]],
        block: &D1Block,
    ) -> D1Result<CasUpdate> {
        self.sync_certificates();
        let record = self.prepare_merging(writer, key_id, extra_parents, block)?;
        self.accept_prepared(record.clone(), block)?;
        Ok(record)
    }

    fn prepare_merging(
        &self,
        writer: &WriterKey,
        key_id: [u8; KEY_ID_LEN],
        extra_parents: &[[u8; 32]],
        block: &D1Block,
    ) -> D1Result<CasUpdate> {
        let wp = writer.public().to_bytes();
        let (rev, epoch, wseq, parents) = self.plan_write(&wp, &key_id, extra_parents, block)?;
        CasUpdate::sign_record(
            writer,
            &self.tag,
            key_id,
            rev,
            epoch,
            wseq,
            &parents,
            block.content_hash(),
        )
    }

    /// Sign the next record of `writer` on `key_id` for `block` (a merge of the `extra_parents` when there are any),
    /// **without storing it**: the outbox signs with this, makes the signed record, its block and the counter durable, and
    /// only then hands the record to [`CasMutableStore::accept_prepared`]. A store that is behind in the replica's
    /// certificate facts is refused here ([`D1Error::StaleFloor`]). Signing twice without accepting gives two records with
    /// the same `wseq`: crate-private, so that nothing signs but through the counter.
    pub(crate) fn prepare_write(
        &self,
        writer: &WriterKey,
        key_id: [u8; KEY_ID_LEN],
        extra_parents: &[[u8; 32]],
        block: &D1Block,
    ) -> D1Result<CasUpdate> {
        if self.needs_certificate_sync() {
            return Err(D1Error::StaleFloor);
        }
        self.prepare_merging(writer, key_id, extra_parents, block)
    }

    /// Store a record signed by [`CasMutableStore::prepare_write`] with its block. It must be admitted: anything else is
    /// an error and nothing is kept.
    pub(crate) fn accept_prepared(&mut self, record: CasUpdate, block: &D1Block) -> D1Result<()> {
        match self.apply_with_block(record, &block.to_canonical_bytes()) {
            ApplyOutcome::Applied | ApplyOutcome::Known => Ok(()),
            other => Err(D1Error::InvalidPartition(format!(
                "the new record was not admitted: {other:?}"
            ))),
        }
    }

    /// The highest `wseq` of `writer`'s records on `key_id` that this store holds (0 if it holds none).
    pub fn own_latest_wseq(&self, key_id: &[u8; KEY_ID_LEN], writer: &[u8; 32]) -> u64 {
        self.own_latest(key_id, writer).map_or(0, |(_, r)| r.wseq)
    }

    // ---- operations of the steward -------------------------------------------------------------------------------

    /// Steward: issue the list for the next epoch (`floor + 1`) naming the eligible writers except `keys`, and hold it.
    /// `ledger` is the ledger's floor for this partition: the call is refused unless this store is exactly at it
    /// (a store that is ahead of it, or for another partition, is refused too), so a store that is behind (restored from a backup, or a second steward
    /// instance) cannot issue a list for an epoch the ledger has already used.
    ///
    /// * Keys that are not eligible writers here (never listed, or already removed) are skipped.
    /// * If **none** of `keys` is eligible the call is refused ([`D1Error::NotAWriter`]) and nothing changes: a rotation
    ///   that removes no one is not a removal.
    /// * The new list may be empty: that is how the last writer is removed.
    /// * The list must take effect here: after it is held the floor must be its epoch. If the steward's certificate does
    ///   not count here (it is revoked, faulted or not held) the call is refused and the store is as it was.
    ///
    /// Records the removed writers already signed stay stored, so honest records built on them stay valid; new records by
    /// them at the new epoch wait forever.
    ///
    /// Returns the list, which the steward publishes with the rotation's grants, and the keys it removed (a subset of
    /// `keys`), so that the steward can check the call removed what it meant to.
    pub fn remove_writer(
        &mut self,
        steward: &StewardSigner,
        ledger: &EpochFloor,
        keys: &[[u8; 32]],
    ) -> D1Result<WriterRemoval> {
        self.sync_certificates();
        self.require_at_ledger(ledger)?;
        let removal = self.plan_removal(steward, keys)?;
        self.admit_planned(&removal)?;
        Ok(removal)
    }

    /// The steward's store must be at the ledger's floor for its partition before it issues the next epoch's list: a store
    /// that is behind plans from lists the ledger has already moved past. A ledger ahead of the store is
    /// [`D1Error::StaleFloor`] (take in what the ledger has, then call again); one for another partition, or behind the
    /// store, is not this store's ledger.
    pub(crate) fn require_at_ledger(&self, ledger: &EpochFloor) -> D1Result<()> {
        if ledger.tag != self.tag {
            return Err(D1Error::InvalidPartition(
                "the ledger floor is for another partition".into(),
            ));
        }
        if ledger.epoch > self.writers.floor {
            return Err(D1Error::StaleFloor);
        }
        if ledger.epoch < self.writers.floor {
            return Err(D1Error::InvalidPartition(
                "this store holds a floor above the ledger's".into(),
            ));
        }
        Ok(())
    }

    /// The removal [`CasMutableStore::remove_writer`] would issue, without holding it.
    pub(crate) fn plan_removal(
        &self,
        steward: &StewardSigner,
        keys: &[[u8; 32]],
    ) -> D1Result<WriterRemoval> {
        if self.writers.floor == 0 {
            return Err(D1Error::KeyMissing(
                "no writer list: the partition has no floor yet".into(),
            ));
        }
        let epoch = self
            .writers
            .floor
            .checked_add(1)
            .ok_or(D1Error::EpochOverflow)?;
        let (removed, keep): (Vec<[u8; 32]>, Vec<[u8; 32]>) = self
            .writers
            .eligible
            .iter()
            .copied()
            .partition(|k| keys.contains(k));
        if removed.is_empty() {
            return Err(D1Error::NotAWriter);
        }
        let list = WriterList::issue(
            steward,
            &self.certs.root().realm_id(),
            &self.tag,
            epoch,
            &keep,
        )?;
        Ok(WriterRemoval { list, removed })
    }

    /// Hold the list of `removal`, planned for the next epoch. Everything that can refuse it is judged **before** anything
    /// changes, so a refusal leaves the store exactly as it was:
    ///
    /// * the list is for the epoch after the floor;
    /// * no live list for a later epoch is held (the list would complete a chain through it and move the floor past the
    ///   epoch the steward is issuing);
    /// * the steward certificate it names counts here (it is held, and neither revoked nor faulted).
    ///
    /// After that the list is live, the floor is its epoch and the keys of `removal` are removed. If that were ever not so
    /// the list is dropped again and the view recomputed from the facts that remain, so that the store still answers what its
    /// own facts say (the same after a reload).
    pub(crate) fn admit_planned(&mut self, removal: &WriterRemoval) -> D1Result<()> {
        let list = &removal.list;
        if self.writers.floor.checked_add(1) != Some(list.epoch) {
            return Err(D1Error::InvalidWriterList(
                "the list is not for the epoch after the floor".into(),
            ));
        }
        if self
            .lists
            .values()
            .any(|h| h.standing == ListStanding::Live && h.list.epoch > list.epoch)
        {
            return Err(D1Error::InvalidWriterList(
                "a live list for a later epoch is held: the next epoch's list would move the floor past it".into(),
            ));
        }
        let standing = list.standing(&self.certs.read(), &self.tag, self.limits.max_writers)?;
        if standing != ListStanding::Live {
            return Err(D1Error::InvalidWriterList(
                "the steward certificate the list names does not count here (not held, revoked or faulted)".into(),
            ));
        }
        self.add_list(list)?;
        let took_effect = self.floor() == Some(list.epoch)
            && removal
                .removed
                .iter()
                .all(|k| self.writers.removed.contains(k));
        if took_effect {
            return Ok(());
        }
        self.discard_live(list);
        Err(D1Error::InvalidWriterList(
            "the list did not take effect: the floor is not its epoch, or a key it removes is still eligible".into(),
        ))
    }

    /// Drop a live list that was held and recompute the view and the stored set from the facts that remain.
    fn discard_live(&mut self, list: &WriterList) {
        self.lists.remove(&list.identity());
        self.recompute_writers();
        self.recompute_all();
    }

    /// Steward: re-issue the list for the floor epoch as a superset that also names `key`, and hold it. There is no
    /// rotation. The list must count here (its steward certificate is held, and neither revoked nor faulted); if it would
    /// not, the call is an error and the store is as it was. A writer that was ever removed is never listed again, and a
    /// union larger than the limit is refused.
    pub fn add_writer(&mut self, steward: &StewardSigner, key: &[u8; 32]) -> D1Result<WriterList> {
        self.sync_certificates();
        let floor = self.writers.floor;
        let Some(current) = self.writers.by_epoch.get(&floor) else {
            return Err(D1Error::KeyMissing(
                "no writer list: the partition has no floor yet".into(),
            ));
        };
        if self.writers.removed.contains(key) {
            return Err(D1Error::InvalidKey(
                "a removed writer key is never listed again".into(),
            ));
        }
        let mut writers: Vec<[u8; 32]> = current.iter().copied().collect();
        if !writers.contains(key) {
            writers.push(*key);
        }
        if writers.len() > self.limits.max_writers {
            return Err(D1Error::TooManyDevices(self.limits.max_writers));
        }
        let list = WriterList::issue(
            steward,
            &self.certs.root().realm_id(),
            &self.tag,
            floor,
            &writers,
        )?;
        // The list must count here, or the key would not be listed and the call would say it was: judged before anything
        // changes.
        let standing = list.standing(&self.certs.read(), &self.tag, self.limits.max_writers)?;
        if standing != ListStanding::Live {
            return Err(D1Error::InvalidWriterList(
                "the steward certificate the list names does not count here (not held, revoked or faulted)".into(),
            ));
        }
        // A live list for the floor epoch that names the key puts it on the list for the floor: it takes effect.
        self.add_list(&list)?;
        Ok(list)
    }
}

#[cfg(test)]
mod tests;
