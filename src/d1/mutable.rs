//! Signed compare-and-swap heads (`3.2A`).
//!
//! A head maps `(partition, key)` to a block hash through a hash-linked chain of Ed25519-signed [`CasUpdate`]s.
//!
//! Accepted only if: signature verifies (`verify_strict`), `rev >= 1`, `rev == 1` iff `prev_hash` is `None`, and
//! `rev == head.rev + 1` with `prev_hash == Some(head.record_hash)`.
//!
//! Rejected outright (`Err`): bad signature, `rev == 0`, malformed `prev_hash`, `rev < head.rev`, an exact replay of the
//! current head, a revision gap on a correctly linked update, and any writer not on the **mandatory** allowlist (the
//! store cannot be built without one; [`CasMutableStore::add_writer`] / [`CasMutableStore::remove_writer`] edit it).
//!
//! **Quarantined, never dropped** (`Ok(CasResult::ConflictQuarantined)`): a *validly signed* update that does not extend
//! the current head: `rev > head.rev` with a different `prev_hash`, or a sibling (`rev == head.rev`, same `prev_hash`,
//! different content). It is kept under the logical path `.conflicts/<key>/<record_hash>`.
//! [`CasMutableStore::resolve_conflict`] hands it back to the caller to merge (typically: re-sign a merged value on top
//! of the head, then resolve).
//!
//! **Deterministic sibling tie-break:** when two valid updates are siblings, the one with the **lowest `record_hash`**
//! is the head and the other is quarantined, whichever arrived first. Replicas that receive the same siblings in any
//! order therefore converge on the same head *and* the same quarantine. When the incoming sibling wins, the displaced
//! head is quarantined and the result is still [`CasResult::ConflictQuarantined`] (with `conflict_id` = the displaced
//! record and `current_head` = the new head), so callers have one code path for "a conflict was recorded".
//!
//! Keys under `.conflicts` are reserved (they would collide with the quarantine namespace) and are rejected.
//!
//! This store is in-memory and backend-agnostic; persisting heads and `.conflicts/` entries is the caller's job (the
//! record bytes and path are exposed for that).

use super::crypto::put_lp;
use super::error::{D1Error, D1Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::collections::BTreeMap;

const DOMAIN: &[u8] = b"benixos-d1-cas-v1\0";
const RECORD_DOMAIN: &[u8] = b"benixos-d1-cas-record-v1\0";
pub const MAX_KEY_LEN: usize = 256;
pub const MAX_PRINCIPAL_LEN: usize = 128;
pub const MAX_CONFLICTS_PER_KEY: usize = 64;

const RESERVED_SEGMENT_PREFIX: &str = ".conflicts";

/// Validate a logical key: `[A-Za-z0-9._/-]`, no empty, `.` or `..` segments, no leading `/`, and no segment starting
/// with `.conflicts` (reserved for the quarantine namespace).
pub fn validate_key(key: &str) -> D1Result<()> {
    let ok = !key.is_empty()
        && key.len() <= MAX_KEY_LEN
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
        && key.split('/').all(|s| {
            !s.is_empty() && s != "." && s != ".." && !s.starts_with(RESERVED_SEGMENT_PREFIX)
        });
    if ok {
        Ok(())
    } else {
        Err(D1Error::InvalidKey(format!("`{key}`")))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasUpdate {
    pub partition: String,
    pub key: String,
    pub rev: u64,
    /// `None` only for `rev == 1`.
    pub prev_hash: Option<[u8; 32]>,
    pub target_block_hash: [u8; 32],
    pub writer_principal: String,
    pub writer_pubkey: [u8; 32],
    pub signature: [u8; 64],
}

impl CasUpdate {
    /// Domain-separated canonical bytes that are signed.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut b = DOMAIN.to_vec();
        put_lp(&mut b, self.partition.as_bytes());
        put_lp(&mut b, self.key.as_bytes());
        b.extend_from_slice(&self.rev.to_be_bytes());
        match &self.prev_hash {
            None => b.push(0),
            Some(h) => {
                b.push(1);
                b.extend_from_slice(h);
            }
        }
        b.extend_from_slice(&self.target_block_hash);
        put_lp(&mut b, self.writer_principal.as_bytes());
        b.extend_from_slice(&self.writer_pubkey);
        b
    }

    /// Hash of the whole signed record; what the next update's `prev_hash` points at, and the `.conflicts/` entry name.
    pub fn record_hash(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(RECORD_DOMAIN);
        h.update(&self.signing_bytes());
        h.update(&self.signature);
        *h.finalize().as_bytes()
    }

    /// Build and sign an update.
    pub fn sign(
        signer: &SigningKey,
        writer_principal: &str,
        partition: &str,
        key: &str,
        rev: u64,
        prev_hash: Option<[u8; 32]>,
        target_block_hash: [u8; 32],
    ) -> CasUpdate {
        let mut u = CasUpdate {
            partition: partition.to_string(),
            key: key.to_string(),
            rev,
            prev_hash,
            target_block_hash,
            writer_principal: writer_principal.to_string(),
            writer_pubkey: signer.verifying_key().to_bytes(),
            signature: [0u8; 64],
        };
        u.signature = signer.sign(&u.signing_bytes()).to_bytes();
        u
    }

    fn verify(&self) -> D1Result<()> {
        let vk =
            VerifyingKey::from_bytes(&self.writer_pubkey).map_err(|_| D1Error::BadSignature)?;
        let sig = Signature::from_bytes(&self.signature);
        vk.verify_strict(&self.signing_bytes(), &sig)
            .map_err(|_| D1Error::BadSignature)
    }

    /// Logical path of this record if quarantined: `.conflicts/<key>/<record_hash hex>`.
    pub fn conflict_path(&self) -> String {
        format!(
            ".conflicts/{}/{}",
            self.key,
            hex::encode(self.record_hash())
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasHead {
    pub rev: u64,
    pub record_hash: [u8; 32],
    pub target_block_hash: [u8; 32],
    pub writer_principal: String,
}

impl CasHead {
    fn of(u: &CasUpdate) -> Self {
        CasHead {
            rev: u.rev,
            record_hash: u.record_hash(),
            target_block_hash: u.target_block_hash,
            writer_principal: u.writer_principal.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CasResult {
    Applied {
        head: CasHead,
    },
    /// Valid but diverged; stored, head unchanged. `conflict_id` is the record hash.
    ConflictQuarantined {
        conflict_id: [u8; 32],
        current_head: Option<CasHead>,
    },
}

type Slot = (String, String);

pub struct CasMutableStore {
    heads: BTreeMap<Slot, CasUpdate>,
    conflicts: BTreeMap<Slot, BTreeMap<[u8; 32], CasUpdate>>,
    /// `principal -> pubkey`. Mandatory: an update is accepted only if its `(writer_principal, writer_pubkey)` is here.
    /// An empty allowlist accepts nothing (fail closed).
    writers: BTreeMap<String, [u8; 32]>,
}

impl CasMutableStore {
    /// The only constructor: a store always has an explicit writer allowlist (`principal -> Ed25519 verifying key`).
    /// An unknown key is never accepted by default.
    pub fn with_writers(writers: BTreeMap<String, [u8; 32]>) -> Self {
        Self {
            heads: BTreeMap::new(),
            conflicts: BTreeMap::new(),
            writers,
        }
    }

    /// Authorize `principal` to write with `key`. Replaces any earlier key for that principal.
    pub fn add_writer(&mut self, principal: &str, key: &VerifyingKey) {
        self.writers.insert(principal.to_string(), key.to_bytes());
    }

    /// De-authorize `principal`. Returns `true` if it was authorized. Records it already signed stay in the chain.
    pub fn remove_writer(&mut self, principal: &str) -> bool {
        self.writers.remove(principal).is_some()
    }

    /// De-authorize every principal registered with this verifying key. Returns how many were removed.
    pub fn remove_writer_key(&mut self, key: &VerifyingKey) -> usize {
        let kb = key.to_bytes();
        let before = self.writers.len();
        self.writers.retain(|_, v| *v != kb);
        before - self.writers.len()
    }

    pub fn is_authorized(&self, principal: &str, key: &[u8; 32]) -> bool {
        self.writers.get(principal) == Some(key)
    }

    pub fn head(&self, partition: &str, key: &str) -> Option<CasHead> {
        self.heads
            .get(&(partition.to_string(), key.to_string()))
            .map(CasHead::of)
    }

    /// The signed record currently at the head (for replication).
    pub fn head_update(&self, partition: &str, key: &str) -> Option<&CasUpdate> {
        self.heads.get(&(partition.to_string(), key.to_string()))
    }

    pub fn head_updates(&self) -> impl Iterator<Item = &CasUpdate> {
        self.heads.values()
    }

    pub fn apply(&mut self, u: CasUpdate) -> D1Result<CasResult> {
        if u.partition.is_empty() || u.partition.len() > super::block::MAX_PARTITION_LEN {
            return Err(D1Error::InvalidPartition("length out of range".into()));
        }
        validate_key(&u.key)?;
        if u.writer_principal.is_empty() || u.writer_principal.len() > MAX_PRINCIPAL_LEN {
            return Err(D1Error::UnauthorizedWriter(u.writer_principal.clone()));
        }
        if u.rev == 0 {
            return Err(D1Error::ZeroRev);
        }
        if (u.rev == 1) != u.prev_hash.is_none() {
            return Err(D1Error::InvalidPrev(u.rev));
        }
        u.verify()?;
        if !self.is_authorized(&u.writer_principal, &u.writer_pubkey) {
            return Err(D1Error::UnauthorizedWriter(u.writer_principal.clone()));
        }

        let slot: Slot = (u.partition.clone(), u.key.clone());
        let record_hash = u.record_hash();
        match self.heads.get(&slot) {
            None if u.rev == 1 => {
                let head = CasHead::of(&u);
                self.heads.insert(slot, u);
                Ok(CasResult::Applied { head })
            }
            None => self.quarantine(slot, u, None),
            Some(cur) => {
                let cur = cur.clone();
                let cur_hash = cur.record_hash();
                if u.rev < cur.rev || record_hash == cur_hash {
                    return Err(D1Error::StaleRev {
                        rev: u.rev,
                        current: cur.rev,
                    });
                }
                if u.prev_hash == Some(cur_hash) {
                    let expected = cur.rev.checked_add(1).ok_or(D1Error::RevOverflow)?;
                    if u.rev != expected {
                        return Err(D1Error::RevGap {
                            rev: u.rev,
                            expected,
                        });
                    }
                    let head = CasHead::of(&u);
                    self.heads.insert(slot, u);
                    return Ok(CasResult::Applied { head });
                }
                // Siblings: same revision on the same parent. The lowest record hash wins, on every replica.
                if u.rev == cur.rev && u.prev_hash == cur.prev_hash && record_hash < cur_hash {
                    let bucket = self.conflicts.entry(slot.clone()).or_default();
                    // `u` leaves quarantine (if it was there) and the displaced head takes a slot.
                    let freed = usize::from(bucket.contains_key(&record_hash));
                    if bucket.len() - freed >= MAX_CONFLICTS_PER_KEY {
                        return Err(D1Error::TooManyConflicts);
                    }
                    bucket.remove(&record_hash);
                    bucket.insert(cur_hash, cur);
                    let head = CasHead::of(&u);
                    self.heads.insert(slot, u);
                    return Ok(CasResult::ConflictQuarantined {
                        conflict_id: cur_hash,
                        current_head: Some(head),
                    });
                }
                let current = Some(CasHead::of(&cur));
                self.quarantine(slot, u, current)
            }
        }
    }

    fn quarantine(
        &mut self,
        slot: Slot,
        u: CasUpdate,
        current_head: Option<CasHead>,
    ) -> D1Result<CasResult> {
        let id = u.record_hash();
        let bucket = self.conflicts.entry(slot).or_default();
        if !bucket.contains_key(&id) && bucket.len() >= MAX_CONFLICTS_PER_KEY {
            return Err(D1Error::TooManyConflicts);
        }
        bucket.insert(id, u);
        Ok(CasResult::ConflictQuarantined {
            conflict_id: id,
            current_head,
        })
    }

    /// Every quarantined update across all keys (for replication).
    pub fn conflict_updates(&self) -> impl Iterator<Item = &CasUpdate> {
        self.conflicts.values().flat_map(|m| m.values())
    }

    /// Is `record_hash` already quarantined for `(partition, key)`?
    pub fn has_conflict(&self, partition: &str, key: &str, record_hash: &[u8; 32]) -> bool {
        self.conflicts
            .get(&(partition.to_string(), key.to_string()))
            .is_some_and(|m| m.contains_key(record_hash))
    }

    /// Quarantined updates for a key, ordered by record hash.
    pub fn list_conflicts(&self, partition: &str, key: &str) -> Vec<&CasUpdate> {
        self.conflicts
            .get(&(partition.to_string(), key.to_string()))
            .map(|m| m.values().collect())
            .unwrap_or_default()
    }

    /// Take a quarantined update out of quarantine and return it for merging. Nothing is deleted without the caller
    /// receiving it.
    pub fn resolve_conflict(
        &mut self,
        partition: &str,
        key: &str,
        conflict_id: [u8; 32],
    ) -> D1Result<CasUpdate> {
        let slot = (partition.to_string(), key.to_string());
        let bucket = self
            .conflicts
            .get_mut(&slot)
            .ok_or(D1Error::ConflictNotFound)?;
        let u = bucket
            .remove(&conflict_id)
            .ok_or(D1Error::ConflictNotFound)?;
        if bucket.is_empty() {
            self.conflicts.remove(&slot);
        }
        Ok(u)
    }
}
