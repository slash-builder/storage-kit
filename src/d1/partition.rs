//! Partition hierarchy and lazy epoch rotation (`3.1A`).
//!
//! * `person:<id>/private`, `household/<name>`, `household/stewardship` are first-class kinds with strict slugs.
//! * **Revocation is lazy**: [`PartitionState::revoke_device`] drops the device and bumps `epoch_id` immediately. Nothing is
//!   re-encrypted; every *new* block uses `K_epoch+1` and excludes the device, so the revoked device gets
//!   [`D1Error::KeyMissing`] (or [`D1Error::AeadAuthFailed`] if it forges its way past the list). Old blocks stay readable
//!   to whoever could already read them until [`rekey_block`] is run on the ones that matter.
//! * [`export_partition_bundle`] lets a departing member take `person:<id>/private` (blocks plus the epoch keys needed
//!   to read them) without `K_realm` and without touching any `household/*` partition.

use super::block::D1Block;
use super::crypto::{aead_open, aead_seal, put_lp};
use super::error::{D1Error, D1Result};
use super::keys::{derive_epoch_key, DeviceWrapSecret, KEpoch, KRealm};
use std::collections::BTreeMap;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const MAX_SLUG_LEN: usize = 64;
/// Reserved: `household/stewardship` is its own kind, so a shared partition may not use this name.
const STEWARDSHIP: &str = "stewardship";

fn validate_slug(what: &str, s: &str) -> D1Result<()> {
    let ok_chars = s
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if s.is_empty()
        || s.len() > MAX_SLUG_LEN
        || !ok_chars
        || s.starts_with(['-', '_'])
        || s.ends_with(['-', '_'])
    {
        return Err(D1Error::InvalidPartition(format!(
            "{what} must be 1-{MAX_SLUG_LEN} chars of [a-z0-9_-], not starting or ending with - or _"
        )));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PartitionKind {
    /// `person:<id>/private`
    PersonPrivate(String),
    /// `household/<name>` (never `stewardship`)
    HouseholdShared(String),
    /// `household/stewardship`
    HouseholdStewardship,
}

impl PartitionKind {
    pub fn person_private(id: &str) -> D1Result<Self> {
        validate_slug("person id", id)?;
        Ok(Self::PersonPrivate(id.to_string()))
    }

    pub fn household_shared(name: &str) -> D1Result<Self> {
        validate_slug("household partition name", name)?;
        if name == STEWARDSHIP {
            return Err(D1Error::InvalidPartition(
                "`stewardship` is reserved for PartitionKind::HouseholdStewardship".into(),
            ));
        }
        Ok(Self::HouseholdShared(name.to_string()))
    }

    /// Canonical partition id string, used in KDF input and AEAD AAD.
    pub fn id(&self) -> String {
        match self {
            Self::PersonPrivate(p) => format!("person:{p}/private"),
            Self::HouseholdShared(n) => format!("household/{n}"),
            Self::HouseholdStewardship => format!("household/{STEWARDSHIP}"),
        }
    }

    /// Parse and validate a canonical id; `parse(k.id()) == k`.
    pub fn parse(id: &str) -> D1Result<Self> {
        if let Some(rest) = id.strip_prefix("person:") {
            let p = rest
                .strip_suffix("/private")
                .ok_or_else(|| D1Error::InvalidPartition(format!("bad person partition `{id}`")))?;
            return Self::person_private(p);
        }
        if let Some(name) = id.strip_prefix("household/") {
            return if name == STEWARDSHIP {
                Ok(Self::HouseholdStewardship)
            } else {
                Self::household_shared(name)
            };
        }
        Err(D1Error::InvalidPartition(format!(
            "unknown partition `{id}`"
        )))
    }
}

/// The realm holder's view of one partition: its kind, current epoch and enrolled devices (with their wrap secrets).
#[derive(Clone, Debug)]
pub struct PartitionState {
    kind: PartitionKind,
    epoch_id: u64,
    /// Revocation floor: new writes must be sealed at an epoch `>=` this. Raised to the new epoch on every revocation.
    minimum_write_epoch: u64,
    devices: BTreeMap<String, DeviceWrapSecret>,
}

impl PartitionState {
    pub fn new(kind: PartitionKind) -> Self {
        Self {
            kind,
            epoch_id: 1,
            minimum_write_epoch: 1,
            devices: BTreeMap::new(),
        }
    }

    /// The lowest epoch a *new write* may be sealed at. Reads of older blocks are unaffected.
    pub fn minimum_write_epoch(&self) -> u64 {
        self.minimum_write_epoch
    }

    pub fn kind(&self) -> &PartitionKind {
        &self.kind
    }
    pub fn id(&self) -> String {
        self.kind.id()
    }
    pub fn epoch_id(&self) -> u64 {
        self.epoch_id
    }
    pub fn is_enrolled(&self, device_id: &str) -> bool {
        self.devices.contains_key(device_id)
    }

    /// Enrol a device. Enrolment does not rotate the epoch: it only affects blocks written from now on.
    pub fn enroll(&mut self, device_id: &str, secret: DeviceWrapSecret) -> D1Result<()> {
        if device_id.is_empty() || device_id.len() > super::block::MAX_DEVICE_ID_LEN {
            return Err(D1Error::MalformedBlock(
                "device id length out of range".into(),
            ));
        }
        if !self.devices.contains_key(device_id) && self.devices.len() >= super::block::MAX_DEVICES
        {
            return Err(D1Error::TooManyDevices(super::block::MAX_DEVICES));
        }
        self.devices.insert(device_id.to_string(), secret);
        Ok(())
    }

    /// Revoke a device: remove it and move to `epoch_id + 1` immediately (`3.1A`), raising the minimum write epoch to
    /// match. Returns the new epoch. Fails with [`D1Error::EpochOverflow`] (changing nothing) if the epoch counter is
    /// exhausted. To also cut the device's *signing* authority, use `SecretStore::revoke_device` (or remove its key from
    /// the `CasMutableStore` writers yourself): epoch rotation alone does not stop a still-authorized signing key.
    pub fn revoke_device(&mut self, device_id: &str) -> D1Result<u64> {
        if !self.devices.contains_key(device_id) {
            return Err(D1Error::KeyMissing(device_id.to_string()));
        }
        let next = self.epoch_id.checked_add(1).ok_or(D1Error::EpochOverflow)?;
        self.devices.remove(device_id);
        self.epoch_id = next;
        self.minimum_write_epoch = next;
        Ok(next)
    }

    pub fn epoch_key(&self, realm: &KRealm) -> KEpoch {
        derive_epoch_key(realm, &self.id(), self.epoch_id)
    }

    /// `K_epoch` for an arbitrary epoch of this partition (realm holder only).
    pub fn epoch_key_for(&self, realm: &KRealm, epoch_id: u64) -> KEpoch {
        derive_epoch_key(realm, &self.id(), epoch_id)
    }

    /// Encrypt a new block at the current epoch for every currently enrolled device.
    pub fn seal(&self, realm: &KRealm, plaintext: &[u8]) -> D1Result<D1Block> {
        let k = self.epoch_key(realm);
        let devs: Vec<(&str, &DeviceWrapSecret)> =
            self.devices.iter().map(|(d, s)| (d.as_str(), s)).collect();
        D1Block::seal(&self.id(), self.epoch_id, &k, plaintext, &devs)
    }

    /// Open a block of any epoch of this partition as `device_id`, deriving that epoch's key from `realm`.
    pub fn open(
        &self,
        realm: &KRealm,
        block: &D1Block,
        device_id: &str,
        secret: &DeviceWrapSecret,
    ) -> D1Result<Zeroizing<Vec<u8>>> {
        if block.partition != self.id() {
            return Err(D1Error::InvalidPartition(format!(
                "block belongs to `{}`, not `{}`",
                block.partition,
                self.id()
            )));
        }
        let k = derive_epoch_key(realm, &block.partition, block.epoch_id);
        block.open(&k, device_id, secret)
    }

    /// Disaster recovery: open a block of any epoch of this partition using **only** the (recovered) `K_realm`. No
    /// device, device secret or enrolment state is consulted, so it works with every device destroyed.
    pub fn open_with_realm(&self, realm: &KRealm, block: &D1Block) -> D1Result<Zeroizing<Vec<u8>>> {
        if block.partition != self.id() {
            return Err(D1Error::InvalidPartition(format!(
                "block belongs to `{}`, not `{}`",
                block.partition,
                self.id()
            )));
        }
        block.open_with_realm(realm)
    }
}

/// Optional background re-key (`3.1A`): decrypt an old block with an authorized device and write it fresh at the
/// partition's *current* epoch (new `K_dek`, new nonce, current device list). Run it on sensitive partitions
/// (`person:<id>/private`, passwords) to evict a revoked device from old data too.
pub fn rekey_block(
    block: &D1Block,
    opener_id: &str,
    opener_secret: &DeviceWrapSecret,
    state: &PartitionState,
    realm: &KRealm,
) -> D1Result<D1Block> {
    let pt = state.open(realm, block, opener_id, opener_secret)?;
    state.seal(realm, &pt)
}

// ---------------------------------------------------------------------------------------------------------------
// Export / detach

/// One-time key protecting the epoch keys inside a [`PartitionBundle`]. Hand it to the departing member out of band.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct BundleKey([u8; 32]);

impl BundleKey {
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(b)
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for BundleKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BundleKey([redacted])")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrappedEpochKey {
    pub epoch_id: u64,
    pub nonce: [u8; 24],
    pub wrapped: Vec<u8>,
}

/// A self-contained copy of one `person:<id>/private` partition. Contains no `K_realm` and nothing from `household/*`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartitionBundle {
    pub partition: String,
    pub blocks: Vec<D1Block>,
    pub epoch_keys: Vec<WrappedEpochKey>,
}

fn bundle_aad(partition: &str, epoch_id: u64) -> Vec<u8> {
    let mut aad = b"benixos-d1-bundle-v1".to_vec();
    put_lp(&mut aad, partition.as_bytes());
    aad.extend_from_slice(&epoch_id.to_be_bytes());
    aad
}

/// Export `blocks` of a person's private partition. Only [`PartitionKind::PersonPrivate`] is exportable; every block
/// must belong to it (a stray household block is an error, never silently included or dropped).
pub fn export_partition_bundle(
    state: &PartitionState,
    realm: &KRealm,
    blocks: &[D1Block],
) -> D1Result<(PartitionBundle, BundleKey)> {
    if !matches!(state.kind(), PartitionKind::PersonPrivate(_)) {
        return Err(D1Error::NotDetachable(state.id()));
    }
    let pid = state.id();
    if let Some(b) = blocks.iter().find(|b| b.partition != pid) {
        return Err(D1Error::InvalidPartition(format!(
            "block from `{}` cannot be exported with `{pid}`",
            b.partition
        )));
    }
    let key = BundleKey::from_bytes(super::keys::random_bytes32()?);
    let mut epochs: Vec<u64> = blocks.iter().map(|b| b.epoch_id).collect();
    epochs.sort_unstable();
    epochs.dedup();
    let mut epoch_keys = Vec::with_capacity(epochs.len());
    for e in epochs {
        let k = derive_epoch_key(realm, &pid, e);
        let (nonce, wrapped) = aead_seal(key.as_bytes(), &bundle_aad(&pid, e), k.as_bytes())?;
        epoch_keys.push(WrappedEpochKey {
            epoch_id: e,
            nonce,
            wrapped,
        });
    }
    Ok((
        PartitionBundle {
            partition: pid,
            blocks: blocks.to_vec(),
            epoch_keys,
        },
        key,
    ))
}

/// A bundle after import: the unwrapped epoch keys, ready to open blocks with a device's own wrap secret.
pub struct ImportedPartition {
    pub partition: String,
    pub blocks: Vec<D1Block>,
    epoch_keys: BTreeMap<u64, KEpoch>,
}

impl ImportedPartition {
    pub fn open(
        &self,
        index: usize,
        device_id: &str,
        secret: &DeviceWrapSecret,
    ) -> D1Result<Zeroizing<Vec<u8>>> {
        let block = self
            .blocks
            .get(index)
            .ok_or_else(|| D1Error::MalformedBlock("no such block".into()))?;
        if block.partition != self.partition {
            return Err(D1Error::InvalidPartition(format!(
                "block belongs to `{}`, not `{}`",
                block.partition, self.partition
            )));
        }
        let k = self
            .epoch_keys
            .get(&block.epoch_id)
            .ok_or_else(|| D1Error::KeyMissing(format!("epoch {}", block.epoch_id)))?;
        block.open(k, device_id, secret)
    }
}

pub fn import_partition_bundle(
    bundle: &PartitionBundle,
    key: &BundleKey,
) -> D1Result<ImportedPartition> {
    if !matches!(
        PartitionKind::parse(&bundle.partition)?,
        PartitionKind::PersonPrivate(_)
    ) {
        return Err(D1Error::NotDetachable(bundle.partition.clone()));
    }
    // Every block must claim the bundle's partition *before* any key is unwrapped or any block is opened.
    if let Some(b) = bundle
        .blocks
        .iter()
        .find(|b| b.partition != bundle.partition)
    {
        return Err(D1Error::InvalidPartition(format!(
            "bundle for `{}` contains a block from `{}`",
            bundle.partition, b.partition
        )));
    }
    let mut epoch_keys = BTreeMap::new();
    for w in &bundle.epoch_keys {
        let raw = Zeroizing::new(aead_open(
            key.as_bytes(),
            &w.nonce,
            &bundle_aad(&bundle.partition, w.epoch_id),
            &w.wrapped,
        )?);
        let arr: Zeroizing<[u8; 32]> = Zeroizing::new(
            raw.as_slice()
                .try_into()
                .map_err(|_| D1Error::AeadAuthFailed)?,
        );
        epoch_keys.insert(w.epoch_id, KEpoch::from_bytes(*arr));
    }
    Ok(ImportedPartition {
        partition: bundle.partition.clone(),
        blocks: bundle.blocks.clone(),
        epoch_keys,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revoke_at_max_epoch_is_an_error_and_changes_nothing() {
        let mut st = PartitionState::new(PartitionKind::person_private("dj").unwrap());
        st.enroll("venus", DeviceWrapSecret::generate().unwrap())
            .unwrap();
        st.epoch_id = u64::MAX;
        assert_eq!(
            st.revoke_device("venus").unwrap_err(),
            D1Error::EpochOverflow
        );
        assert!(
            st.is_enrolled("venus"),
            "a failed revocation keeps the device"
        );
        assert_eq!(st.epoch_id(), u64::MAX);
        assert_eq!(st.minimum_write_epoch(), 1);
    }
}
