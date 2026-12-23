//! Test support: a small world of named writers, records, lists, certificates and blocks, with real keys, real signatures
//! and real hashes, built the way the scenario descriptions read ("record `a2`, by writer `a`, epoch 1, `wseq` 2, on top
//! of `a1`").

use crate::d1::block::{D1Block, RealmWrap};
use crate::d1::cert::{CertStore, RealmRoot, StewardCert, StewardCertRevocation, StewardSigner};
use crate::d1::head::{CasMutableStore, Limits};
use crate::d1::keys::PartitionTag;
use crate::d1::mutable::CasUpdate;
use crate::d1::seal::DeviceSealKey;
use crate::d1::writer_list::WriterList;
use ed25519_dalek::{Signer, SigningKey};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

/// The limits the small universes run under: a fork limit of 1 and at most 4 writers per list, so that a few records
/// reach both. (The rule's own numbers are 3 and 16; they are covered separately.)
pub const SCALED: Limits = Limits {
    fork_limit: 1,
    max_writers: 4,
    ..Limits::SPEC
};

pub type F = Rc<Fact>;

pub enum Fact {
    Rec(RecFact),
    Block(BlockFact),
    List(ListFact),
    Cert(CertFact),
    Revoke(RevokeFact),
}

pub struct RecFact {
    pub name: String,
    pub update: CasUpdate,
    pub hash: [u8; 32],
    pub sig_ok: bool,
    /// The block that travels with the record, if it does not need a separate fact: `(address, bytes, header tag, header
    /// epoch)`.
    pub companion: Option<([u8; 32], Vec<u8>, PartitionTag, u64)>,
    /// The record names a block that is a fact of its own.
    pub detached: bool,
}

pub struct BlockFact {
    pub name: String,
    /// The address records name.
    pub address: [u8; 32],
    pub bytes: Vec<u8>,
    /// The bytes hash to the address.
    pub ok: bool,
    pub tag: PartitionTag,
    pub epoch: u64,
}

pub struct ListFact {
    pub name: String,
    pub list: WriterList,
    pub sig_ok: bool,
}

pub struct CertFact {
    pub name: String,
    pub cert: StewardCert,
    pub serial: u32,
    pub sig_ok: bool,
}

pub struct RevokeFact {
    pub name: String,
    pub revocation: StewardCertRevocation,
    pub serial: u32,
    pub sig_ok: bool,
}

impl Fact {
    pub fn name(&self) -> &str {
        match self {
            Fact::Rec(r) => &r.name,
            Fact::Block(b) => &b.name,
            Fact::List(l) => &l.name,
            Fact::Cert(c) => &c.name,
            Fact::Revoke(r) => &r.name,
        }
    }

    /// A key that is the same for the same fact: used to recognise a fact offered twice.
    pub fn key(&self) -> String {
        match self {
            Fact::Rec(r) => format!("r:{}", hex::encode(r.hash)),
            other => format!("m:{}", other.name()),
        }
    }

    /// What a replica holds a steward fact by: `L` + a list's full wire form (signature included), `C` + a certificate's
    /// wire form, `R` + a revocation's.
    /// Two facts with the same identity are one fact, whatever the scenario calls them.
    pub fn steward_id(&self) -> Vec<u8> {
        match self {
            Fact::List(l) => [&b"L"[..], &l.list.to_bytes()].concat(),
            Fact::Cert(c) => [&b"C"[..], &c.cert.to_bytes()].concat(),
            Fact::Revoke(r) => [&b"R"[..], &r.revocation.to_bytes()].concat(),
            _ => panic!("{} is not a steward fact", self.name()),
        }
    }

    pub fn rec(&self) -> &RecFact {
        match self {
            Fact::Rec(r) => r,
            _ => panic!("{} is not a record", self.name()),
        }
    }
}

#[derive(Default)]
struct Names {
    writers: BTreeMap<[u8; 32], String>,
    records: BTreeMap<[u8; 32], String>,
    steward: BTreeMap<Vec<u8>, String>,
}

/// The realm, the partition, the certificates and every key the scenarios use.
pub struct World {
    pub tag: PartitionTag,
    pub other_tag: PartitionTag,
    pub realm_id: [u8; 32],
    pub other_realm: [u8; 32],
    pub key_id: [u8; 16],
    pub limits: Limits,
    root: SigningKey,
    /// Steward certificates by the name scenarios give them: serial and signer. `"C0"` is configured at setup in every
    /// replica; `"CX"` is signed under but never held by anyone.
    signers: BTreeMap<&'static str, (u32, StewardSigner)>,
    names: RefCell<Names>,
}

fn seed(label: &str) -> [u8; 32] {
    *blake3::hash(format!("d1c78 {label}").as_bytes()).as_bytes()
}

fn seq(start: u8, n: usize) -> Vec<u8> {
    (0..n).map(|i| start.wrapping_add(i as u8)).collect()
}

impl World {
    pub fn new() -> Self {
        Self::with_limits(SCALED)
    }

    pub fn with_limits(limits: Limits) -> Self {
        let root = SigningKey::from_bytes(&seed("root"));
        let realm_id: [u8; 32] = seq(0x80, 32).try_into().unwrap();
        let seal = DeviceSealKey::from_bytes([0x55; 32]).public();
        let mut signers = BTreeMap::new();
        for (name, serial) in [("C0", 1u32), ("E10bC1", 2), ("CX", 99)] {
            let key = SigningKey::from_bytes(&seed(&format!("steward {name}")));
            let cert =
                StewardCert::issue(&root, &realm_id, serial, &key.verifying_key(), &seal).unwrap();
            signers.insert(name, (serial, StewardSigner::new(key, cert).unwrap()));
        }
        World {
            tag: PartitionTag::from_bytes(seq(0xA0, 16).try_into().unwrap()),
            other_tag: PartitionTag::from_bytes(seq(0xB0, 16).try_into().unwrap()),
            realm_id,
            other_realm: seq(0xD0, 32).try_into().unwrap(),
            key_id: seq(0xC0, 16).try_into().unwrap(),
            limits,
            root,
            signers,
            names: RefCell::new(Names::default()),
        }
    }

    pub fn realm_root(&self) -> RealmRoot {
        RealmRoot::new(&self.root.verifying_key(), self.realm_id).unwrap()
    }

    /// A certificate store as every replica starts: pinned root and the setup certificate `C0`.
    pub fn certs(&self) -> CertStore {
        let mut c = CertStore::new(self.realm_root());
        c.add_certificate(self.signers["C0"].1.cert()).unwrap();
        c
    }

    /// A valid certificate for the serial of `C0` with another body: held beside it, it makes the serial faulted.
    pub fn clash_with_c0(&self) -> StewardCert {
        let key = SigningKey::from_bytes(&seed("clash"));
        let seal = DeviceSealKey::from_bytes([0x66; 32]).public();
        StewardCert::issue(
            &self.root,
            &self.realm_id,
            self.serial("C0"),
            &key.verifying_key(),
            &seal,
        )
        .unwrap()
    }

    /// `n` valid certificates for serials from 1000 up, signed by the realm root (a long list of certificate facts).
    pub fn many_certs(&self, n: u32) -> Vec<StewardCert> {
        let seal = DeviceSealKey::from_bytes([0x55; 32]).public();
        (0..n)
            .map(|i| {
                let key = SigningKey::from_bytes(&seed(&format!("many {i}")));
                StewardCert::issue(
                    &self.root,
                    &self.realm_id,
                    1000 + i,
                    &key.verifying_key(),
                    &seal,
                )
                .unwrap()
            })
            .collect()
    }

    pub fn store(&self, waiting_capacity: usize) -> CasMutableStore {
        CasMutableStore::with_limits(self.tag, self.certs(), self.limits)
            .with_waiting_capacity(waiting_capacity)
    }

    pub fn signer(&self, cert: &str) -> &StewardSigner {
        &self.signers[cert].1
    }

    pub fn serial(&self, cert: &str) -> u32 {
        self.signers[cert].0
    }

    pub fn writer_key(&self, name: &str) -> SigningKey {
        SigningKey::from_bytes(&seed(&format!("writer {name}")))
    }

    /// The writer as a device holds it.
    pub fn wk(&self, name: &str) -> crate::d1::writer::WriterKey {
        self.writer_pub(name);
        crate::d1::writer::WriterKey::for_tests(self.writer_key(name))
    }

    /// A block a writer would attach to a new record: a valid block for this partition at `epoch`.
    pub fn block(&self, epoch: u64, label: &str) -> D1Block {
        D1Block::from_canonical_bytes(&self.block_bytes(&self.tag, epoch, label)).unwrap()
    }

    pub fn writer_pub(&self, name: &str) -> [u8; 32] {
        let p = self.writer_key(name).verifying_key().to_bytes();
        self.names.borrow_mut().writers.insert(p, name.to_string());
        p
    }

    pub fn writer_name(&self, p: &[u8; 32]) -> String {
        self.names
            .borrow()
            .writers
            .get(p)
            .cloned()
            .unwrap_or_else(|| hex::encode(&p[..4]))
    }

    pub fn record_name(&self, h: &[u8; 32]) -> String {
        self.names
            .borrow()
            .records
            .get(h)
            .cloned()
            .unwrap_or_else(|| format!("?{}", hex::encode(&h[..4])))
    }

    pub fn steward_fact_name(&self, bytes: &[u8]) -> String {
        self.names
            .borrow()
            .steward
            .get(bytes)
            .cloned()
            .unwrap_or_else(|| format!("?{}", hex::encode(&bytes[..bytes.len().min(6)])))
    }

    /// A structurally valid block with filler where the ciphertext would be (the smallest padded size).
    pub fn block_bytes(&self, tag: &PartitionTag, epoch: u64, label: &str) -> Vec<u8> {
        let filler = |what: &str, n: usize| -> Vec<u8> {
            let mut out = Vec::new();
            let mut i = 0u32;
            while out.len() < n {
                out.extend_from_slice(
                    blake3::hash(format!("{label}/{what}/{i}").as_bytes()).as_bytes(),
                );
                i += 1;
            }
            out.truncate(n);
            out
        };
        D1Block {
            version: 4,
            tag: *tag,
            epoch_id: epoch,
            nonce: filler("n", 24).try_into().unwrap(),
            ciphertext: filler("ct", 256 + 16),
            realm_wrap: RealmWrap {
                nonce: filler("wn", 24).try_into().unwrap(),
                wrapped_dek: filler("wd", 48).try_into().unwrap(),
            },
        }
        .to_canonical_bytes()
    }

    /// The good bytes of a block that is offered as a fact of its own, and its address.
    pub fn good_block(&self, label: &str, tag: &PartitionTag, epoch: u64) -> ([u8; 32], Vec<u8>) {
        let bytes = self.block_bytes(tag, epoch, label);
        (*blake3::hash(&bytes).as_bytes(), bytes)
    }

    pub fn block_fact(
        &self,
        name: &str,
        address: [u8; 32],
        bytes: Vec<u8>,
        ok: bool,
        tag: &PartitionTag,
        epoch: u64,
    ) -> F {
        Rc::new(Fact::Block(BlockFact {
            name: name.to_string(),
            address,
            bytes,
            ok,
            tag: *tag,
            epoch,
        }))
    }

    /// A record in the making: `rec("a2", "a", 1, 2, &[&a1])` is record `a2` by writer `a`, epoch 1, `wseq` 2, on `a1`.
    pub fn rec(
        &self,
        name: &str,
        writer: &str,
        epoch: u64,
        wseq: u64,
        parents: &[&F],
    ) -> RecSpec<'_> {
        let rev = 1 + parents
            .iter()
            .map(|p| p.rec().update.rev)
            .max()
            .unwrap_or(0);
        RecSpec {
            w: self,
            name: name.to_string(),
            writer: writer.to_string(),
            epoch,
            wseq,
            parents: parents.iter().map(|p| p.rec().hash).collect(),
            raw_order: false,
            rev,
            block_epoch: epoch,
            sig_ok: true,
            tag: self.tag,
            block_tag: None,
            detached: None,
            key_id: None,
        }
    }

    /// A writer list in the making: `list("W1ab", 1, "ab")` names writers `a` and `b` for epoch 1.
    pub fn list(&self, name: &str, epoch: u64, writers: &str) -> ListSpec<'_> {
        ListSpec {
            w: self,
            name: name.to_string(),
            epoch,
            writers: writers.chars().map(|c| c.to_string()).collect(),
            sig_ok: true,
            sig_bytes: None,
            realm: self.realm_id,
            tag: self.tag,
            cert: "C0",
            unsorted: false,
        }
    }

    pub fn list_of(&self, name: &str, epoch: u64, writers: &[&str]) -> ListSpec<'_> {
        let mut s = self.list(name, epoch, "");
        s.writers = writers.iter().map(|w| w.to_string()).collect();
        s
    }

    /// A certificate fact (`"E10bC1"`); `"C0"` is held by every replica from the start and may be offered again.
    pub fn cert(&self, name: &str) -> F {
        let (serial, signer) = &self.signers[name];
        let cert = signer.cert().clone();
        self.names
            .borrow_mut()
            .steward
            .entry([&b"C"[..], &cert.to_bytes()].concat())
            .or_insert_with(|| name.to_string());
        Rc::new(Fact::Cert(CertFact {
            name: name.to_string(),
            cert,
            serial: *serial,
            sig_ok: true,
        }))
    }

    /// The realm root's revocation of certificate `cert`, named for the scenario.
    pub fn revoke(&self, name: &str, cert: &str) -> F {
        let serial = self.signers[cert].0;
        let revocation =
            StewardCertRevocation::issue(&self.root, &self.realm_id, serial, serial + 1);
        self.names
            .borrow_mut()
            .steward
            .entry([&b"R"[..], &revocation.to_bytes()].concat())
            .or_insert_with(|| name.to_string());
        Rc::new(Fact::Revoke(RevokeFact {
            name: name.to_string(),
            revocation,
            serial,
            sig_ok: true,
        }))
    }

    fn flip(sig: &mut [u8; 64]) {
        sig[5] ^= 1;
    }
}

pub struct RecSpec<'w> {
    w: &'w World,
    name: String,
    writer: String,
    epoch: u64,
    wseq: u64,
    parents: Vec<[u8; 32]>,
    raw_order: bool,
    rev: u64,
    block_epoch: u64,
    sig_ok: bool,
    tag: PartitionTag,
    block_tag: Option<PartitionTag>,
    detached: Option<[u8; 32]>,
    key_id: Option<[u8; 16]>,
}

impl RecSpec<'_> {
    /// A key other than the world's.
    pub fn on_key(mut self, key_id: [u8; 16]) -> Self {
        self.key_id = Some(key_id);
        self
    }

    pub fn rev(mut self, rev: u64) -> Self {
        self.rev = rev;
        self
    }

    pub fn block_epoch(mut self, e: u64) -> Self {
        self.block_epoch = e;
        self
    }

    pub fn bad_sig(mut self) -> Self {
        self.sig_ok = false;
        self
    }

    pub fn tag_u(mut self) -> Self {
        self.tag = self.w.other_tag;
        self
    }

    pub fn block_tag_u(mut self) -> Self {
        self.block_tag = Some(self.w.other_tag);
        self
    }

    /// The block is a fact of its own, at this address.
    pub fn detached(mut self, address: [u8; 32]) -> Self {
        self.detached = Some(address);
        self
    }

    /// Parents that are not records of the scenario (names no one holds), in the order given.
    pub fn parents_raw(mut self, parents: Vec<[u8; 32]>) -> Self {
        self.parents = parents;
        self.raw_order = true;
        self
    }

    /// Add parents that do not exist anywhere.
    pub fn ghost(mut self, h: [u8; 32]) -> Self {
        self.parents.push(h);
        self
    }

    pub fn mk(mut self) -> F {
        if !self.raw_order {
            self.parents.sort_unstable();
        }
        let block_tag = self.block_tag.unwrap_or(self.tag);
        let (target, companion) = match self.detached {
            Some(a) => (a, None),
            None => {
                let bytes = self.w.block_bytes(
                    &block_tag,
                    self.block_epoch,
                    &format!("{}/{}", self.name, self.block_epoch),
                );
                let address = *blake3::hash(&bytes).as_bytes();
                (address, Some((address, bytes, block_tag, self.block_epoch)))
            }
        };
        let signer = self.w.writer_key(&self.writer);
        let mut update = CasUpdate {
            tag: self.tag,
            key_id: self.key_id.unwrap_or(self.w.key_id),
            rev: self.rev,
            epoch: self.epoch,
            wseq: self.wseq,
            parents: self.parents,
            target_block_hash: target,
            writer_pub: signer.verifying_key().to_bytes(),
            signature: [0u8; 64],
        };
        update.signature = signer.sign(&update.signing_bytes()).to_bytes();
        if !self.sig_ok {
            World::flip(&mut update.signature);
        }
        let hash = update.record_hash();
        {
            let mut n = self.w.names.borrow_mut();
            n.records.insert(hash, self.name.clone());
            n.writers.insert(update.writer_pub, self.writer.clone());
        }
        Rc::new(Fact::Rec(RecFact {
            name: self.name,
            update,
            hash,
            sig_ok: self.sig_ok,
            companion,
            detached: self.detached.is_some(),
        }))
    }
}

pub struct ListSpec<'w> {
    w: &'w World,
    name: String,
    epoch: u64,
    writers: Vec<String>,
    sig_ok: bool,
    /// Replace the signature with these bytes (which do not verify).
    sig_bytes: Option<[u8; 64]>,
    realm: [u8; 32],
    tag: PartitionTag,
    cert: &'static str,
    unsorted: bool,
}

impl ListSpec<'_> {
    pub fn bad_sig(mut self) -> Self {
        self.sig_ok = false;
        self
    }

    /// The body is the same and the signature is all zeros: it does not verify, and it sorts before every signature.
    pub fn zero_sig(mut self) -> Self {
        self.sig_ok = false;
        self.sig_bytes = Some([0u8; 64]);
        self
    }

    /// These signature bytes, which do not verify.
    pub fn with_sig(mut self, bytes: [u8; 64]) -> Self {
        self.sig_ok = false;
        self.sig_bytes = Some(bytes);
        self
    }

    /// The signature is all `0xff`: it does not verify, and it sorts after every signature.
    pub fn max_sig(mut self) -> Self {
        self.sig_ok = false;
        self.sig_bytes = Some([0xffu8; 64]);
        self
    }

    pub fn realm_q(mut self) -> Self {
        self.realm = self.w.other_realm;
        self
    }

    pub fn tag_u(mut self) -> Self {
        self.tag = self.w.other_tag;
        self
    }

    pub fn cert(mut self, name: &'static str) -> Self {
        self.cert = name;
        self
    }

    /// Writers in descending order, so that the list does not parse.
    pub fn unsorted(mut self) -> Self {
        self.unsorted = true;
        self
    }

    pub fn mk(self) -> F {
        let mut writers: Vec<[u8; 32]> =
            self.writers.iter().map(|w| self.w.writer_pub(w)).collect();
        writers.sort_unstable();
        writers.dedup();
        if self.unsorted {
            writers.reverse();
        }
        let (serial, signer) = &self.w.signers[self.cert];
        let mut list = WriterList {
            realm_id: self.realm,
            tag: self.tag,
            epoch: self.epoch,
            writers,
            steward_cert_serial: *serial,
            signature: [0u8; 64],
        };
        list.signature = signer.sign(&list.signing_bytes());
        if let Some(bytes) = self.sig_bytes {
            list.signature = bytes;
        } else if !self.sig_ok {
            World::flip(&mut list.signature);
        }
        self.w
            .names
            .borrow_mut()
            .steward
            .entry([&b"L"[..], &list.to_bytes()].concat())
            .or_insert_with(|| self.name.clone());
        Rc::new(Fact::List(ListFact {
            name: self.name,
            list,
            sig_ok: self.sig_ok,
        }))
    }
}

// ---- delivering facts to a store -------------------------------------------------------------------------------------

/// Offer one fact to a store the way a replica receives it: a record brings its companion block with it. A block offered
/// on its own is held only if a record held there names it (see `CasMutableStore::add_block_bytes`).
pub fn offer(store: &mut CasMutableStore, f: &Fact) {
    offer_among(store, f, &[]);
}

/// [`offer`], for a record whose block is a fact of its own: the record is offered together with every block fact among
/// `delivered` for its address, as a peer sends a record with its block (a block that arrived before its record was not
/// held, since no record there named it).
pub fn offer_among(store: &mut CasMutableStore, f: &Fact, delivered: &[&Fact]) {
    offer_among_unchecked(store, f, delivered);
    assert_eq!(
        store.waiting_target_index_len(),
        store.waiting_len(),
        "every waiting record is indexed under the block it names, and nothing else is"
    );
}

fn offer_among_unchecked(store: &mut CasMutableStore, f: &Fact, delivered: &[&Fact]) {
    match f {
        Fact::Rec(r) => {
            match &r.companion {
                Some((_, bytes, _, _)) => {
                    store.apply_with_block(r.update.clone(), bytes);
                }
                None => {
                    for b in delivered {
                        if let Fact::Block(b) = b {
                            if b.address == r.update.target_block_hash {
                                store.apply_with_block(r.update.clone(), &b.bytes);
                            }
                        }
                    }
                    store.apply(r.update.clone());
                }
            };
        }
        Fact::Block(b) => {
            store.add_block_bytes(&b.address, &b.bytes);
        }
        Fact::List(l) => {
            let _ = store.add_list(&l.list);
        }
        Fact::Cert(c) => {
            let _ = store.add_certificate(&c.cert);
        }
        Fact::Revoke(r) => {
            let _ = store.apply_revocation(&r.revocation);
        }
    }
}

/// Whether the store holds the fact (a record: stores it; the others: has taken it in).
pub fn holds(store: &CasMutableStore, w: &World, f: &Fact) -> bool {
    match f {
        Fact::Rec(r) => store.record(&w.key_id, &r.hash).is_some(),
        Fact::Block(b) => b.ok && store.block_bytes(&b.address).is_some(),
        Fact::List(l) => store
            .snapshot(&w.key_id)
            .steward_facts
            .contains(&[&b"L"[..], &l.list.to_bytes()].concat()),
        Fact::Cert(c) => store
            .snapshot(&w.key_id)
            .steward_facts
            .contains(&[&b"C"[..], &c.cert.to_bytes()].concat()),
        Fact::Revoke(r) => store
            .snapshot(&w.key_id)
            .steward_facts
            .contains(&[&b"R"[..], &r.revocation.to_bytes()].concat()),
    }
}

/// What a replica holds that counts (stored records, steward facts, the blocks stored records name), for noticing that
/// nothing changed; the buffer of waiting records is not part of it. The sets themselves, not their sizes: a fact that is dropped
/// while another arrives (an unchecked list, once its certificate is held) leaves the sizes equal.
pub type Held = (BTreeSet<[u8; 32]>, BTreeSet<Vec<u8>>, BTreeSet<[u8; 32]>);

pub fn size(store: &CasMutableStore, w: &World) -> Held {
    let snap = store.snapshot(&w.key_id);
    (
        snap.stored,
        snap.steward_facts,
        store
            .offered_facts()
            .blocks
            .iter()
            .map(|(a, _)| *a)
            .collect(),
    )
}

/// Re-request: offer everything not held until nothing changes (what `sync_from` does for a peer that holds it). A record
/// whose block is a fact of its own is offered together with the block facts for its address, as a peer sends it.
pub fn anti_entropy(store: &mut CasMutableStore, w: &World, facts: &[F]) {
    let all: Vec<&Fact> = facts.iter().map(|f| &**f).collect();
    loop {
        let before = size(store, w);
        for f in facts {
            if !holds(store, w, f) {
                offer_among(store, f, &all);
            }
        }
        if size(store, w) == before {
            return;
        }
    }
}

/// The three buffer variants every universe runs under.
pub const BUFFERS: [usize; 3] = [usize::MAX, 0, 2];
