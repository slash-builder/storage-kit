//! One [`D1Block`] per secret (`3.3A`), layered over [`CasMutableStore`].
//!
//! A secret is a CAS key: a random 16-byte [`SecretId`] chosen when it is created, whose head record points at the
//! secret's block. Two replicas that add *different* secrets offline touch different keys and merge with no conflict; the
//! same secret edited on both sides becomes a conflict of that key, decided on every replica by the head rule
//! ([`super::head`]) and settled by a merge record ([`SecretStore::resolve_conflict`]).
//!
//! ## Names
//! No record, block or key names a secret or a writer: the key is an opaque id and the writer is a public key. The
//! secret's **name** is inside its sealed value:
//!
//! ```text
//! plaintext = version(1) = 1 || u16be(name_len) || name (UTF-8, 1 to 128 bytes) || value
//! ```
//!
//! so a device that opens the block reads the name with the value, and everything a custodian or a peer stores (record
//! bytes, block bytes, keys) holds no name. A device keeps a **local index** from name to the ids that carry it, and from
//! id to name ([`SecretStore::find`], [`SecretStore::name_of`]): a cache of what the device has written or read, never
//! sent anywhere, rebuilt from the heads by [`SecretStore::rebuild_index`]. Two devices that create the same name while
//! apart get two ids, and the index lists both.
//!
//! **The index is not authenticated.** It records what this device has read or written, and nothing proves a name belongs
//! to the id it is listed under beyond that: any writer eligible in the partition can create a secret with a name this
//! device already uses, and [`SecretStore::find`] then lists two ids, in no meaningful order. A caller treats more than one
//! id as a conflict to settle and never takes the first silently; a name a peer changed shows as the old one until the
//! secret is read again ([`SecretStore::get_secret`], [`SecretStore::rebuild_index`]). Names are compared as bytes: two
//! normalisations of one text are two names. **Padding hides the length of a name only within a size bucket**: the sealed
//! plaintext (the name and the value together) is padded with Padmé ([`super::pad`]), so every plaintext of up to 252
//! bytes, name included, has one size, and above that the name moves the size of the block only across a bucket boundary.
//!
//! ## Signing
//! A device signs through its [`Outbox`] and nowhere else ([`SecretStore::put`], [`SecretStore::create`],
//! [`SecretStore::resolve_conflict`], [`SecretStore::upload_drafts`]): the outbox keeps the write counter and refuses to sign
//! while a restore is required, so a `wseq` is never signed twice and a restored device writes only after the steward's
//! grant.
//!
//! ## Keys
//! Reading and writing take a [`DeviceKeyring`] (the epoch keys that device was granted), never `K_realm`: a reader cannot
//! be handed the realm key, so it cannot derive an epoch it was not granted. Only [`SecretStore::revoke_device`], a steward
//! operation, takes the realm key and signer.
//!
//! ```compile_fail
//! // `get` takes the device's keyring, not the realm key: a reader holding `K_realm` was the defect this removed.
//! use storage_kit::d1::*;
//! fn read(store: &SecretStore, realm: &KRealm, id: &SecretId, fresh: &Freshness) {
//!     let _ = store.get(realm, id, fresh);
//! }
//! ```
//!
//! ## Writers, the floor and fresh reads
//! Who may write is decided by the writer lists the store holds, never by anything local. A writer must be on the list for
//! the floor epoch, and a new value is sealed at the floor epoch. A revoked device's key is left off the list of the next
//! epoch ([`SecretStore::revoke_device`] issues it with the rotation), so whatever it signs afterwards can never be a head.
//!
//! Every read and write takes a [`Freshness`]: the newest ledger floor the device holds, the time and whether the device is
//! at home. A floor older than the window (24 hours, or 7 days at home), or naming an epoch this replica holds no live list
//! for, fails closed with [`D1Error::StaleFloor`] until the device reaches the ledger again.
//!
//! [`SecretStore::sync_from`] replicates *history*: it takes every record a peer has stored, whatever its epoch. A stale
//! peer's longer chain at an old epoch is stored and does not displace a current head.

use super::block::D1Block;
use super::cert::{CertAdded, SharedCertStore, StewardCert, StewardCertRevocation, StewardSigner};
use super::device::DeviceSecrets;
use super::error::{D1Error, D1Result};
use super::grant::DeviceKeyring;
use super::head::{
    ApplyOutcome, CasMutableStore, EpochFloor, ListAdded, SyncReport, WriterRemoval,
};
use super::keys::{KRealm, PartitionTag};
use super::mutable::{CasUpdate, KEY_ID_LEN};
use super::outbox::{Durable, Outbox, SignedWrite};
use super::partition::{PartitionState, RotationGrants};
use super::writer::WriterKey;
use super::writer_list::WriterList;
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

/// The opaque id of one secret: the CAS `key_id` of its records. It is random, so it says nothing about the secret.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecretId([u8; KEY_ID_LEN]);

impl SecretId {
    /// A fresh random id.
    pub fn generate() -> D1Result<Self> {
        Ok(Self(super::crypto::random_array::<KEY_ID_LEN>()?))
    }

    pub fn from_bytes(bytes: [u8; KEY_ID_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_ID_LEN] {
        &self.0
    }

    /// Lower-case hex, 32 characters.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl std::fmt::Debug for SecretId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretId({})", self.to_hex())
    }
}

/// What a device knows about how current its view of the partition is: the newest ledger floor it holds for the partition,
/// the time (seconds since the Unix epoch, UTC) and whether it can reach the steward's node directly on the household
/// network right now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Freshness {
    pub floor: EpochFloor,
    pub now: u64,
    pub at_home: bool,
}

/// The most bytes in a secret's name.
pub const MAX_SECRET_NAME_LEN: usize = 128;
const PLAINTEXT_VERSION: u8 = 1;

/// A secret as a device reads it: its name and its value.
pub struct Secret {
    pub name: String,
    pub value: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secret")
            .field("name", &"[redacted]")
            .field("value", &"[redacted]")
            .finish()
    }
}

/// What [`SecretStore::upload_drafts`] did.
#[derive(Debug, Default)]
pub struct UploadReport {
    /// The drafts that were signed, in order: what to publish (they are also in the outbox until marked published).
    pub signed: Vec<SignedWrite>,
    /// Why the upload stopped before the last draft, if it did: that draft and the ones after it are still drafts.
    pub stopped: Option<D1Error>,
}

/// What [`SecretStore::rebuild_index`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IndexReport {
    /// Secrets whose head was opened and named.
    pub indexed: usize,
    /// Secrets that have a head this device cannot open (a key it was never granted) or that is not a well-formed secret:
    /// they are left out of the index.
    pub unreadable: Vec<SecretId>,
}

pub(crate) fn check_name(name: &str) -> D1Result<()> {
    if name.is_empty() || name.len() > MAX_SECRET_NAME_LEN {
        return Err(D1Error::InvalidSecretName(format!(
            "a secret's name is 1 to {MAX_SECRET_NAME_LEN} bytes, not {}",
            name.len()
        )));
    }
    Ok(())
}

/// `version || u16be(name_len) || name || value`.
fn encode_secret(name: &str, value: &[u8]) -> D1Result<Zeroizing<Vec<u8>>> {
    check_name(name)?;
    let mut out = Zeroizing::new(Vec::with_capacity(3 + name.len() + value.len()));
    out.push(PLAINTEXT_VERSION);
    out.extend_from_slice(&(name.len() as u16).to_be_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(value);
    Ok(out)
}

/// Strict read of [`encode_secret`]'s bytes: a version this code knows, a name of 1 to 128 bytes that is UTF-8, and the
/// value that follows it.
fn decode_secret(plain: &[u8]) -> D1Result<Secret> {
    let bad = |what: &str| D1Error::MalformedSecret(what.to_string());
    let (&version, rest) = plain.split_first().ok_or_else(|| bad("empty"))?;
    if version != PLAINTEXT_VERSION {
        return Err(bad("an unknown version"));
    }
    let (len, rest) = rest.split_at_checked(2).ok_or_else(|| bad("truncated"))?;
    let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
    if len == 0 || len > MAX_SECRET_NAME_LEN {
        return Err(bad("a name of an impossible length"));
    }
    let (name, value) = rest.split_at_checked(len).ok_or_else(|| bad("truncated"))?;
    let name = std::str::from_utf8(name).map_err(|_| bad("a name that is not UTF-8"))?;
    Ok(Secret {
        name: name.to_string(),
        value: Zeroizing::new(value.to_vec()),
    })
}

/// The secrets of one partition.
pub struct SecretStore {
    cas: CasMutableStore,
    /// The local index: id -> name, and name -> ids. A cache (see the module docs).
    names: BTreeMap<SecretId, String>,
    by_name: BTreeMap<String, BTreeSet<SecretId>>,
}

impl SecretStore {
    /// An empty store for `partition`, trusting the realm root `certs` pins. It holds no writer list yet: until the steward's
    /// lists are added ([`SecretStore::add_writer_list`]) nothing can be written or read. Pass a clone of the replica's
    /// [`SharedCertStore`] (the same handle as its keyring and its other partitions' stores) so that a certificate or a
    /// revocation learned by one is known to all; a [`super::cert::CertStore`] makes a store of its own.
    pub fn new(partition: &PartitionState, certs: impl Into<SharedCertStore>) -> Self {
        Self::over(CasMutableStore::new(*partition.tag(), certs))
    }

    /// A store over a CAS store that already holds facts. The CAS store must serve `partition`'s tag: one that serves
    /// another partition is [`D1Error::InvalidPartition`], so that what is done to `partition` is never done to the
    /// records of another.
    pub fn with_cas(partition: &PartitionState, cas: CasMutableStore) -> D1Result<Self> {
        if cas.tag() != partition.tag() {
            return Err(D1Error::InvalidPartition(format!(
                "the CAS store is not for partition {}",
                partition.id()
            )));
        }
        Ok(Self::over(cas))
    }

    /// An empty store for the partition labelled `tag`, for a device: a device holds a partition's tag (it learns it from
    /// the epoch grants it accepts, [`DeviceKeyring::latest_epoch_for_tag`]) and has no [`PartitionState`], which only the
    /// steward holds. The store is as gated as one made with [`SecretStore::new`]: it holds no writer list yet, so nothing
    /// can be written or read until the steward's lists are added ([`SecretStore::add_writer_list`]); every read and write
    /// is checked against the floor and the freshness of the caller's [`Freshness`]; and a record, a block or a list for
    /// another partition is refused. Pass a clone of the replica's [`SharedCertStore`] (for a device,
    /// [`DeviceKeyring::certificate_handle`]) so that a certificate or a revocation learned by one is known to all.
    pub fn for_tag(tag: PartitionTag, certs: impl Into<SharedCertStore>) -> Self {
        Self::over(CasMutableStore::new(tag, certs))
    }

    /// A store over a CAS store that already holds facts, for a device (see [`SecretStore::for_tag`]). The CAS store must
    /// serve `tag`: one that serves another partition is [`D1Error::InvalidPartition`], so that what is done to the
    /// partition labelled `tag` is never done to the records of another.
    pub fn with_cas_for_tag(tag: &PartitionTag, cas: CasMutableStore) -> D1Result<Self> {
        if cas.tag() != tag {
            return Err(D1Error::InvalidPartition(format!(
                "the CAS store is not for the partition labelled {}",
                hex::encode(tag.as_bytes())
            )));
        }
        Ok(Self::over(cas))
    }

    fn over(cas: CasMutableStore) -> Self {
        Self {
            cas,
            names: BTreeMap::new(),
            by_name: BTreeMap::new(),
        }
    }

    /// The CAS store underneath, for replication, persistence and inspection. What it answers is not gated by a fresh
    /// floor: read secrets with [`SecretStore::get`].
    pub fn cas(&self) -> &CasMutableStore {
        &self.cas
    }

    pub fn tag(&self) -> &PartitionTag {
        self.cas.tag()
    }

    /// Take the replica's certificate facts into account (see [`CasMutableStore::sync_certificates`]).
    pub fn sync_certificates(&mut self) {
        self.cas.sync_certificates();
    }

    /// Hold a steward certificate (see [`CasMutableStore::add_certificate`]).
    pub fn add_certificate(&mut self, cert: &StewardCert) -> D1Result<CertAdded> {
        self.cas.add_certificate(cert)
    }

    /// Hold a realm-root revocation of a steward certificate (see [`CasMutableStore::apply_revocation`]).
    pub fn apply_revocation(&mut self, revocation: &StewardCertRevocation) -> D1Result<bool> {
        self.cas.apply_revocation(revocation)
    }

    /// Hold a steward-signed writer list (see [`CasMutableStore::add_list`]).
    pub fn add_writer_list(&mut self, list: &WriterList) -> D1Result<ListAdded> {
        self.cas.add_list(list)
    }

    fn require_fresh(&self, fresh: &Freshness) -> D1Result<()> {
        if self
            .cas
            .floor_is_fresh(&fresh.floor, fresh.now, fresh.at_home)
        {
            Ok(())
        } else {
            Err(D1Error::StaleFloor)
        }
    }

    /// A new secret: a fresh random id, `name` and `value` sealed together at the floor epoch (see [`SecretStore::put`]).
    /// Returns the id and the signed record. Two devices that create the same name apart get two ids.
    #[allow(clippy::too_many_arguments)]
    pub fn create<D: Durable>(
        &mut self,
        keys: &DeviceKeyring,
        writer: &WriterKey,
        outbox: &mut Outbox<D>,
        unit: &DeviceSecrets,
        name: &str,
        value: &[u8],
        fresh: &Freshness,
    ) -> D1Result<(SecretId, CasUpdate)> {
        let id = SecretId::generate()?;
        let record = self.put(keys, writer, outbox, unit, &id, name, value, fresh)?;
        Ok((id, record))
    }

    /// Seal `name` and `value` together as one block at the floor epoch and make it the next value of secret `id`, written
    /// by `writer`. The name is a name of 1 to [`MAX_SECRET_NAME_LEN`] bytes and travels only inside the sealed block. The
    /// writer must be eligible on this replica (listed for the floor, never removed, not banned on this key), the device
    /// must hold the floor epoch's key (`KeyMissing` otherwise), and `fresh` must be fresh ([`D1Error::StaleFloor`]). The
    /// returned signed record is the one the `outbox` made durable with its block and the counter before it was stored or
    /// returned; it stays there until published ([`Outbox::unpublished`]). The outbox refuses ([`D1Error::RestorePending`],
    /// [`D1Error::WriterBehind`], [`D1Error::TooLarge`]) when it may not sign.
    #[allow(clippy::too_many_arguments)]
    pub fn put<D: Durable>(
        &mut self,
        keys: &DeviceKeyring,
        writer: &WriterKey,
        outbox: &mut Outbox<D>,
        unit: &DeviceSecrets,
        id: &SecretId,
        name: &str,
        value: &[u8],
        fresh: &Freshness,
    ) -> D1Result<CasUpdate> {
        let plain = encode_secret(name, value)?;
        self.cas.sync_certificates();
        self.require_fresh(fresh)?;
        let floor = self
            .cas
            .floor()
            .ok_or_else(|| D1Error::KeyMissing("no writer list for the partition".into()))?;
        let block = keys.seal_for_tag(self.cas.tag(), floor, &plain)?;
        let record = outbox
            .sign_write(unit, &mut self.cas, writer, id.0, &block)?
            .record;
        self.index(*id, name);
        Ok(record)
    }

    /// Settle conflicts of secret `id` with a merge record whose name and value are `name` and `value` (see
    /// [`Outbox::sign_merge`]); it is signed and made durable like [`SecretStore::put`]. To keep the current value, pass
    /// the head's.
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_conflict<D: Durable>(
        &mut self,
        keys: &DeviceKeyring,
        writer: &WriterKey,
        outbox: &mut Outbox<D>,
        unit: &DeviceSecrets,
        id: &SecretId,
        chosen: &[[u8; 32]],
        name: &str,
        value: &[u8],
        fresh: &Freshness,
    ) -> D1Result<CasUpdate> {
        let plain = encode_secret(name, value)?;
        self.cas.sync_certificates();
        self.require_fresh(fresh)?;
        let floor = self
            .cas
            .floor()
            .ok_or_else(|| D1Error::KeyMissing("no writer list for the partition".into()))?;
        let block = keys.seal_for_tag(self.cas.tag(), floor, &plain)?;
        let record = outbox
            .sign_merge(unit, &mut self.cas, writer, id.0, chosen, &block)?
            .record;
        self.index(*id, name);
        Ok(record)
    }

    /// Sign the outbox's drafts, oldest first, **once**: this is the first time a draft becomes a record. Each is sealed
    /// (name and value together) at the floor epoch, the newest epoch the replica holds a list for, and signed as the next
    /// record of `writer` on its secret, continuing the writer's own chain; the counter and the signed record are made
    /// durable ([`Outbox::sign_write`]) before the record is stored or handed out. The signed writes are returned, and stay
    /// in the outbox until they are marked published: a retry re-sends them ([`SecretStore::publishable`]), and nothing is
    /// ever sealed or signed a second time.
    ///
    /// **`fresh` must be fresh** ([`D1Error::StaleFloor`], the same window as reads: 24 hours away from home, 7 days at
    /// home): a device whose floor is stale keeps its drafts and signs nothing. After that the upload goes draft by draft
    /// and stops at the first that cannot be signed (the writer is not eligible, the device holds no key for the floor, the
    /// state cannot be made durable, ...): that draft and the ones after it are still drafts, and [`UploadReport::stopped`]
    /// says why.
    pub fn upload_drafts<D: Durable>(
        &mut self,
        keys: &DeviceKeyring,
        writer: &WriterKey,
        outbox: &mut Outbox<D>,
        unit: &DeviceSecrets,
        fresh: &Freshness,
    ) -> D1Result<UploadReport> {
        self.cas.sync_certificates();
        self.require_fresh(fresh)?;
        let mut report = UploadReport::default();
        while let Some(draft) = outbox.drafts_front() {
            let (id, name) = (draft.id, draft.name.clone());
            match self.sign_draft(keys, writer, outbox, unit) {
                Ok(written) => {
                    outbox.drop_front_draft();
                    self.index(id, &name);
                    report.signed.push(written);
                }
                Err(e) => {
                    report.stopped = Some(e);
                    break;
                }
            }
        }
        Ok(report)
    }

    fn sign_draft<D: Durable>(
        &mut self,
        keys: &DeviceKeyring,
        writer: &WriterKey,
        outbox: &mut Outbox<D>,
        unit: &DeviceSecrets,
    ) -> D1Result<SignedWrite> {
        let draft = outbox
            .drafts_front()
            .ok_or_else(|| D1Error::SecretNotFound("no draft".into()))?;
        let plain = encode_secret(&draft.name, &draft.value)?;
        let id = draft.id;
        let floor = self
            .cas
            .floor()
            .ok_or_else(|| D1Error::KeyMissing("no writer list for the partition".into()))?;
        let block = keys.seal_for_tag(self.cas.tag(), floor, &plain)?;
        outbox.sign_write(unit, &mut self.cas, writer, id.0, &block)
    }

    /// The signed writes the outbox holds that are not yet published, oldest first, to publish or to re-send as they are,
    /// if the floor `fresh` is fresh: an upload is refused ([`D1Error::StaleFloor`]) when the device's view is stale,
    /// whether it is the first attempt or a retry.
    pub fn publishable<'a, D: Durable>(
        &self,
        outbox: &'a Outbox<D>,
        fresh: &Freshness,
    ) -> D1Result<&'a [SignedWrite]> {
        self.require_fresh(fresh)?;
        Ok(outbox.unpublished())
    }

    /// Read secret `id`: the block its head points at, opened with the epoch key `keys` holds for the block's epoch
    /// (`KeyMissing` if the device was never granted it, for example a block sealed after the device was revoked), and
    /// read as a name and a value. Only the head is ever read: if it cannot be opened the secret is unreadable here, never
    /// replaced by another candidate. `fresh` must be fresh ([`D1Error::StaleFloor`]). Reading also records the name in
    /// the local index.
    pub fn get_secret(
        &mut self,
        keys: &DeviceKeyring,
        id: &SecretId,
        fresh: &Freshness,
    ) -> D1Result<Secret> {
        let secret = self.read_head(keys, id, fresh)?;
        self.index(*id, &secret.name);
        Ok(secret)
    }

    /// The value of secret `id`: [`SecretStore::get_secret`] without the name or the index.
    pub fn get(
        &self,
        keys: &DeviceKeyring,
        id: &SecretId,
        fresh: &Freshness,
    ) -> D1Result<Zeroizing<Vec<u8>>> {
        Ok(self.read_head(keys, id, fresh)?.value)
    }

    fn read_head(
        &self,
        keys: &DeviceKeyring,
        id: &SecretId,
        fresh: &Freshness,
    ) -> D1Result<Secret> {
        self.require_fresh(fresh)?;
        let block = self
            .replication_block(id)
            .ok_or_else(|| D1Error::SecretNotFound(id.to_hex()))?;
        decode_secret(&keys.open(&block)?)
    }

    fn index(&mut self, id: SecretId, name: &str) {
        if let Some(old) = self.names.insert(id, name.to_string()) {
            if old == name {
                return;
            }
            if let Some(ids) = self.by_name.get_mut(&old) {
                ids.remove(&id);
                if ids.is_empty() {
                    self.by_name.remove(&old);
                }
            }
        }
        self.by_name.entry(name.to_string()).or_default().insert(id);
    }

    /// The ids the local index has for `name`, in ascending order (more than one if it was created on two devices).
    pub fn find(&self, name: &str) -> Vec<SecretId> {
        self.by_name
            .get(name)
            .map(|ids| ids.iter().copied().collect())
            .unwrap_or_default()
    }

    /// The name the local index has for `id`.
    pub fn name_of(&self, id: &SecretId) -> Option<&str> {
        self.names.get(id).map(String::as_str)
    }

    /// Rebuild the local index from the heads: every secret that has a head is opened with `keys` and named. The index is
    /// replaced, so a name changed or a secret created on another device shows up, and an entry whose head is gone does
    /// not linger. `fresh` must be fresh ([`D1Error::StaleFloor`]).
    pub fn rebuild_index(
        &mut self,
        keys: &DeviceKeyring,
        fresh: &Freshness,
    ) -> D1Result<IndexReport> {
        self.require_fresh(fresh)?;
        let mut report = IndexReport::default();
        let mut names = Vec::new();
        for id in self.replication_ids() {
            match self.read_head(keys, &id, fresh) {
                Ok(secret) => names.push((id, secret.name)),
                Err(_) => report.unreadable.push(id),
            }
        }
        self.names.clear();
        self.by_name.clear();
        report.indexed = names.len();
        for (id, name) in names {
            self.index(id, &name);
        }
        Ok(report)
    }

    /// The block the head of secret `id` points at, if the floor `fresh` is fresh ([`D1Error::StaleFloor`] otherwise): the
    /// same condition as [`SecretStore::get`], so that a block is never handed to a caller to open that a read would refuse.
    pub fn block(&self, id: &SecretId, fresh: &Freshness) -> D1Result<Option<D1Block>> {
        self.require_fresh(fresh)?;
        Ok(self.replication_block(id))
    }

    /// The secrets that have a head, if the floor `fresh` is fresh ([`D1Error::StaleFloor`] otherwise).
    pub fn ids(&self, fresh: &Freshness) -> D1Result<Vec<SecretId>> {
        self.require_fresh(fresh)?;
        Ok(self.replication_ids())
    }

    /// The block the head of secret `id` points at, with no freshness check: for replication (a peer is sent what is
    /// stored). **It must not be opened to read a secret**: [`SecretStore::get`] is the read, and it refuses a floor that is
    /// not fresh; a caller that opens this block with a keyring reads around that refusal.
    pub fn replication_block(&self, id: &SecretId) -> Option<D1Block> {
        let head = self.cas.head(&id.0)?;
        D1Block::from_canonical_bytes(self.cas.block_bytes(&head.target_block_hash)?).ok()
    }

    /// The secrets that have a head, with no freshness check (for replication; see [`SecretStore::replication_block`]).
    pub fn replication_ids(&self) -> Vec<SecretId> {
        self.cas
            .key_ids()
            .filter(|k| self.cas.head(k).is_some())
            .map(|k| SecretId(*k))
            .collect()
    }

    /// Ingest a record received from elsewhere, with its block if the sender sent it. Replication is not reading or
    /// writing, so no fresh floor is asked for: the record is stored only if the rule admits it (see
    /// [`CasMutableStore::apply`]), whoever sent it.
    pub fn apply(&mut self, update: CasUpdate, block: Option<&D1Block>) -> ApplyOutcome {
        match block {
            Some(b) => self.cas.apply_with_block(update, &b.to_canonical_bytes()),
            None => self.cas.apply(update),
        }
    }

    /// Take everything `other` offers (see [`CasMutableStore::sync_from`]): its steward facts, its blocks and its whole
    /// stored set of records.
    pub fn sync_from(&mut self, other: &SecretStore) -> SyncReport {
        self.cas.sync_from(&other.cas)
    }

    /// Revoke `device_id` end to end (steward only): advance the partition epoch and grant its key to the devices that
    /// remain, and issue the writer list for the new epoch without `writer_keys` (the device's writer keys, from the
    /// steward's roster). Returns the grants, and the list with the keys it removed ([`WriterRemoval`]) so that the steward
    /// can check them against the roster; publish the grants and the list together.
    ///
    /// * `writer_keys` that are not listed in this partition are skipped (a device's keys span partitions and
    ///   generations). If **none** is listed the call is refused ([`D1Error::NotAWriter`]): the device would stay a
    ///   writer.
    /// * The partition state changes only after the new list has been admitted and has taken effect here (the floor is its
    ///   epoch). If anything fails, the state, this store and the grants are as they were: the device is not enrolled
    ///   (`KeyMissing`), the epoch would overflow, `state` is another partition's or not at the epoch the lists are at, or
    ///   the steward's certificate does not count here.
    pub fn revoke_device(
        &mut self,
        state: &mut PartitionState,
        realm: &KRealm,
        steward: &StewardSigner,
        ledger_seq: u64,
        device_id: &str,
        writer_keys: &[[u8; 32]],
    ) -> D1Result<(RotationGrants, WriterRemoval)> {
        self.cas.sync_certificates();
        // The tag is derived from the partition's kind and the realm key: the same tag is the same partition.
        if state.tag() != self.cas.tag() {
            return Err(D1Error::InvalidPartition(state.id()));
        }
        if !state.is_enrolled(device_id) {
            return Err(D1Error::KeyMissing(device_id.to_string()));
        }
        let removal = self.cas.plan_removal(steward, writer_keys)?;
        if Some(removal.list.epoch) != state.epoch_id().checked_add(1) {
            return Err(D1Error::InvalidPartition(
                "the writer lists are not at the partition's current epoch".into(),
            ));
        }
        // The grants are built on a copy of the state, which replaces the state only once the list has taken effect.
        let mut next = state.clone();
        let grants = next.revoke_device(realm, steward, ledger_seq, device_id)?;
        self.cas.admit_planned(&removal)?;
        *state = next;
        Ok((grants, removal))
    }
}
