//! One [`D1Block`] per secret (`3.3A`), layered over [`CasMutableStore`].
//!
//! Secret `name` lives at CAS key `secret/<name>` and points at its own block. Two replicas that add *different*
//! secrets offline therefore touch different keys and merge with zero conflicts; the same secret edited on both sides
//! is quarantined by the CAS layer like any other key (lowest record hash wins the head on every replica).
//!
//! ## Writers and revocation
//! A store is always built with an explicit **writer allowlist**; an unknown Ed25519 key is never accepted.
//! [`SecretStore::revoke_device`] ties revocation to authorship: it rotates the partition epoch, raises the minimum
//! write epoch, *and* removes the device's verifying key from the writers. New writes ([`SecretStore::put`],
//! [`SecretStore::apply`]) must be sealed at `epoch >= minimum_write_epoch`, so a revoked device cannot forge an
//! old-epoch block (which it can still seal with the keys it kept) and install it as a head. Reads of older,
//! pre-revocation blocks keep working.
//!
//! [`SecretStore::sync_from`] replicates *history* and is therefore exempt from the epoch floor (a lagging peer's
//! untouched pre-revocation secrets must still replicate), but it is **not** exempt from the writer allowlist.

use super::block::D1Block;
use super::error::{D1Error, D1Result};
use super::keys::{DeviceWrapSecret, KRealm};
use super::mutable::{CasMutableStore, CasResult, CasUpdate};
use super::partition::PartitionState;
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

pub const SECRET_PREFIX: &str = "secret/";
const MAX_NAME_LEN: usize = 128;

fn validate_name(name: &str) -> D1Result<()> {
    let ok = !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        })
        && !name.starts_with('.');
    if ok {
        Ok(())
    } else {
        Err(D1Error::InvalidKey(format!("secret name `{name}`")))
    }
}

pub struct SecretStore {
    partition_id: String,
    blocks: BTreeMap<[u8; 32], D1Block>,
    cas: CasMutableStore,
    /// Highest revocation floor seen; new writes must be sealed at or above it.
    minimum_write_epoch: u64,
}

impl SecretStore {
    /// A store for `partition` that accepts updates only from `writers` (`principal -> Ed25519 verifying key`).
    pub fn new(partition: &PartitionState, writers: BTreeMap<String, [u8; 32]>) -> Self {
        Self::with_cas(partition, CasMutableStore::with_writers(writers))
    }

    pub fn with_cas(partition: &PartitionState, cas: CasMutableStore) -> Self {
        Self {
            partition_id: partition.id(),
            blocks: BTreeMap::new(),
            cas,
            minimum_write_epoch: partition.minimum_write_epoch(),
        }
    }

    pub fn cas(&self) -> &CasMutableStore {
        &self.cas
    }

    pub fn minimum_write_epoch(&self) -> u64 {
        self.minimum_write_epoch
    }

    /// Authorize another writer.
    pub fn add_writer(&mut self, principal: &str, key: &VerifyingKey) {
        self.cas.add_writer(principal, key);
    }

    /// De-authorize a writer by principal name. Returns `true` if it was authorized.
    pub fn remove_writer(&mut self, principal: &str) -> bool {
        self.cas.remove_writer(principal)
    }

    /// Revoke `device_id` end to end: advance the partition epoch (new blocks exclude the device), raise the minimum
    /// write epoch, and strip `writer_vk` (the device's signing key) from the writers. Returns the new epoch. If the
    /// device is not enrolled or the epoch would overflow, nothing changes.
    pub fn revoke_device(
        &mut self,
        state: &mut PartitionState,
        device_id: &str,
        writer_vk: &VerifyingKey,
    ) -> D1Result<u64> {
        if state.id() != self.partition_id {
            return Err(D1Error::InvalidPartition(state.id()));
        }
        let epoch = state.revoke_device(device_id)?;
        self.cas.remove_writer_key(writer_vk);
        self.minimum_write_epoch = self.minimum_write_epoch.max(state.minimum_write_epoch());
        Ok(epoch)
    }

    fn key(name: &str) -> String {
        format!("{SECRET_PREFIX}{name}")
    }

    /// Encrypt `value` as its own block at the partition's current epoch and advance `secret/<name>`.
    pub fn put(
        &mut self,
        state: &PartitionState,
        realm: &KRealm,
        signer: &SigningKey,
        principal: &str,
        name: &str,
        value: &[u8],
    ) -> D1Result<CasResult> {
        validate_name(name)?;
        if state.id() != self.partition_id {
            return Err(D1Error::InvalidPartition(state.id()));
        }
        self.minimum_write_epoch = self.minimum_write_epoch.max(state.minimum_write_epoch());
        let block = state.seal(realm, value)?;
        self.check_epoch(&block)?;
        let hash = block.content_hash();
        let key = Self::key(name);
        let (rev, prev) = match self.cas.head(&self.partition_id, &key) {
            None => (1, None),
            Some(h) => (
                h.rev.checked_add(1).ok_or(D1Error::RevOverflow)?,
                Some(h.record_hash),
            ),
        };
        let update = CasUpdate::sign(signer, principal, &self.partition_id, &key, rev, prev, hash);
        let res = self.cas.apply(update)?;
        // Keep the block even if the update was quarantined: the conflict record must stay resolvable.
        self.blocks.insert(hash, block);
        Ok(res)
    }

    /// Ingest an already-signed update together with the block it points at, as a **new write**. Rejects (before
    /// touching the CAS) a block that belongs to another partition, does not hash to `update.target_block_hash`, is
    /// not under `secret/<name>`, or is sealed below the minimum write epoch; the CAS then enforces signature,
    /// allowlist and chain rules.
    pub fn apply(
        &mut self,
        state: &PartitionState,
        update: CasUpdate,
        block: D1Block,
    ) -> D1Result<CasResult> {
        if state.id() != self.partition_id || update.partition != self.partition_id {
            return Err(D1Error::InvalidPartition(update.partition));
        }
        let name = update
            .key
            .strip_prefix(SECRET_PREFIX)
            .ok_or_else(|| D1Error::InvalidKey(format!("`{}` is not a secret key", update.key)))?;
        validate_name(name)?;
        if block.partition != self.partition_id {
            return Err(D1Error::InvalidPartition(block.partition));
        }
        if block.content_hash() != update.target_block_hash {
            return Err(D1Error::MalformedBlock(
                "block does not match the update's target hash".into(),
            ));
        }
        self.minimum_write_epoch = self.minimum_write_epoch.max(state.minimum_write_epoch());
        self.check_epoch(&block)?;
        let hash = update.target_block_hash;
        let res = self.cas.apply(update)?;
        self.blocks.insert(hash, block);
        Ok(res)
    }

    fn check_epoch(&self, block: &D1Block) -> D1Result<()> {
        if block.epoch_id < self.minimum_write_epoch {
            return Err(D1Error::EpochBelowMinimum {
                epoch: block.epoch_id,
                minimum: self.minimum_write_epoch,
            });
        }
        Ok(())
    }

    pub fn get(
        &self,
        state: &PartitionState,
        realm: &KRealm,
        name: &str,
        device_id: &str,
        device_secret: &DeviceWrapSecret,
    ) -> D1Result<Zeroizing<Vec<u8>>> {
        validate_name(name)?;
        let head = self
            .cas
            .head(&self.partition_id, &Self::key(name))
            .ok_or_else(|| D1Error::SecretNotFound(name.to_string()))?;
        let block = self
            .blocks
            .get(&head.target_block_hash)
            .ok_or_else(|| D1Error::SecretNotFound(name.to_string()))?;
        state.open(realm, block, device_id, device_secret)
    }

    /// The block currently behind `name` (for replication or for opening with explicit keys).
    pub fn block(&self, name: &str) -> Option<&D1Block> {
        let head = self.cas.head(&self.partition_id, &Self::key(name))?;
        self.blocks.get(&head.target_block_hash)
    }

    /// Every block this store holds (heads and quarantined), e.g. to persist or to feed disaster recovery.
    pub fn blocks(&self) -> impl Iterator<Item = &D1Block> {
        self.blocks.values()
    }

    pub fn names(&self) -> Vec<String> {
        self.cas
            .head_updates()
            .filter(|u| u.partition == self.partition_id)
            .filter_map(|u| u.key.strip_prefix(SECRET_PREFIX).map(str::to_string))
            .collect()
    }

    /// Pull every head and every quarantined update (with its block) from `other`. Disjoint secrets merge cleanly; a
    /// secret changed on both sides comes back as [`CasResult::ConflictQuarantined`]. Because sibling heads are
    /// resolved by lowest record hash and quarantine is replicated too, two replicas that sync both ways end with the
    /// same heads and the same `.conflicts/`.
    pub fn sync_from(&mut self, other: &SecretStore) -> Vec<D1Result<CasResult>> {
        let mut out = Vec::new();
        for u in other.cas.head_updates().chain(other.cas.conflict_updates()) {
            if u.partition != self.partition_id {
                continue;
            }
            let record_hash = u.record_hash();
            let have = self
                .cas
                .head(&u.partition, &u.key)
                .is_some_and(|h| h.record_hash == record_hash)
                || self.cas.has_conflict(&u.partition, &u.key, &record_hash);
            if have {
                continue; // already have it
            }
            match self.cas.apply(u.clone()) {
                // The peer is simply behind us on this key; nothing to learn from it.
                Err(D1Error::StaleRev { .. }) => {}
                r => {
                    if r.is_ok() {
                        if let Some(b) = other.blocks.get(&u.target_block_hash) {
                            if b.content_hash() == u.target_block_hash {
                                self.blocks
                                    .entry(u.target_block_hash)
                                    .or_insert_with(|| b.clone());
                            }
                        }
                    }
                    out.push(r)
                }
            }
        }
        out
    }
}
