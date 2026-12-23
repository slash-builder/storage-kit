//! What a device keeps secret: its seal key and its device root, as one unit, with the writer generations it has used.
//!
//! The device root is 32 random bytes drawn on the device at D-1 enrolment. It is stored **with** the seal key, so one
//! backup of this unit restores everything (the per-partition writer keys are derived from the root, see
//! [`super::writer`], so the only other thing a backup carries is the map of generations below). Every (re-)enrolment draws a **new** root: nothing in this API
//! builds a unit from an existing root and a different seal key, and [`DeviceSecrets::re_enrolled`] draws a new seal key
//! and a new root.
//!
//! The bytes of [`DeviceSecrets::to_bytes`] are
//!
//! ```text
//! version(1) = 2 || seal_key(32) || device_root(32) || backup_id(16) || u32be(n) || n x ( tag(16) || u32be(max_gen) )
//!                                                                                   (85 + 20 n bytes, n <= 1024)
//! ```
//!
//! and are secret: the caller stores them wherever it stores the seal key today (keychain, TPM, encrypted file). The unit
//! zeroizes on drop and prints as `[redacted]`. A version this code does not know is refused, never guessed at; so is a
//! unit whose entries are not in strictly ascending tag order, or whose length is not exactly what `n` says. A unit without
//! the map (version 1) is not read: reading it as "a map with nothing in it" would turn the rule below off silently.
//!
//! ## The generation map
//! For every partition the device holds a grant for, the unit records the **highest writer generation** (`gen`, assigned
//! by the steward inside the grant) the device has ever been given: [`DeviceSecrets::record_gen_persisted`] raises it, never lowers
//! it, and the caller persists the unit again when it returns `true`. A device restored from a backup must not write with
//! the key of a generation it may already have used. The map is a **local floor** for that: [`DeviceSecrets::clears_restore`]
//! says whether a grant's `gen` is greater than every `gen` the backup recorded for the partition. It says nothing about a
//! generation used after the backup was made, because that is not in the map, so it is not proof that a generation is
//! unused. The proof is a grant the steward issues in answer to the device's restore request, bound to a nonce the device
//! issued and carrying a `gen` above every one ever issued to it for the partition (see [`super::restore`]).
//!
//! ## Telling a restored device from an installed one
//! `backup_id` is 16 random bytes drawn when the unit is made. It travels with every backup of the unit, so it cannot
//! tell a restore from the original by itself. What can is a second copy kept where backups do not reach (a keychain item
//! excluded from backup, a file outside the backed-up directories): the [`InstallMarker`], which a device writes there
//! from [`DeviceSecrets::install_marker`] when it creates the unit, and again once it has obtained new writer generations
//! after a restore. [`DeviceSecrets::restore_status`] compares the two: a unit present without its marker, or with the
//! marker of another unit, is [`RestoreStatus::Restored`], and a restored device must obtain a new writer generation for
//! every partition before it writes. A missing or stale marker errs towards "restored".
//!
//! The marker cannot see a backup restored over the same installation it came from (the marker is still there and still
//! matches); the generation map is what a stale unit carries to compare a new grant against, not a way to notice that it
//! is stale.

use super::crypto::random_array;
use super::error::{D1Error, D1Result};
use super::keys::{DeviceRoot, PartitionTag, PARTITION_TAG_LEN};
use super::seal::DeviceSealKey;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// Bytes of [`DeviceSecrets::to_bytes`] with an empty generation map; each entry adds [`GEN_ENTRY_LEN`].
pub const DEVICE_SECRETS_MIN_LEN: usize = 1 + 32 + 32 + BACKUP_ID_LEN + 4;
/// The only version of [`DeviceSecrets::to_bytes`] this code writes and reads.
pub const DEVICE_SECRETS_VERSION: u8 = 2;
/// Bytes of the backup id, and of an [`InstallMarker`].
pub const BACKUP_ID_LEN: usize = 16;
/// Bytes of one generation-map entry: a partition tag and a `u32be` generation.
pub const GEN_ENTRY_LEN: usize = PARTITION_TAG_LEN + 4;
/// The most partitions one unit tracks a generation for. A larger map is refused when read and when recorded.
pub const MAX_TRACKED_PARTITIONS: usize = 1024;

/// A device's seal key and device root, and the highest writer generation it has been given for each partition.
pub struct DeviceSecrets {
    seal_key: DeviceSealKey,
    root: DeviceRoot,
    backup_id: [u8; BACKUP_ID_LEN],
    max_gens: BTreeMap<PartitionTag, u32>,
}

/// What a device keeps where backups do not reach, to tell a restored unit from the one it installed.
/// See [the module docs](self).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InstallMarker([u8; BACKUP_ID_LEN]);

impl InstallMarker {
    pub fn from_bytes(bytes: [u8; BACKUP_ID_LEN]) -> Self {
        Self(bytes)
    }
    pub fn as_bytes(&self) -> &[u8; BACKUP_ID_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for InstallMarker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InstallMarker(..)")
    }
}

/// What [`DeviceSecrets::restore_status`] concluded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreStatus {
    /// The install marker is this unit's: the unit was created or last confirmed on this installation.
    Installed,
    /// There is no marker, or it belongs to another unit: treat the unit as restored from a backup.
    Restored,
}

impl DeviceSecrets {
    /// A fresh seal key and a fresh device root, for a device that is enrolling for the first time.
    pub fn generate() -> D1Result<Self> {
        Ok(Self {
            seal_key: DeviceSealKey::generate()?,
            root: DeviceRoot::generate()?,
            backup_id: random_array::<BACKUP_ID_LEN>()?,
            max_gens: BTreeMap::new(),
        })
    }

    /// A **new** seal key and a **new** device root, for a device that is re-enrolling. The old unit is dropped (and
    /// zeroized), and every writer key derived from the old root is gone with it; the old seal key is never enrolled
    /// again ([`super::partition::PartitionState::re_enroll`]).
    pub fn re_enrolled(self) -> D1Result<Self> {
        drop(self);
        Self::generate()
    }

    /// Read back the bytes [`DeviceSecrets::to_bytes`] returned: a version this code knows
    /// ([`D1Error::UnknownDeviceSecretsVersion`]), exactly the length the entry count says, at most
    /// [`MAX_TRACKED_PARTITIONS`] entries, in strictly ascending tag order. Anything else is refused and nothing is built.
    pub fn from_bytes(bytes: &[u8]) -> D1Result<Self> {
        let Some((&version, _)) = bytes.split_first() else {
            return Err(D1Error::InvalidKey("device secrets are empty".into()));
        };
        if version != DEVICE_SECRETS_VERSION {
            return Err(D1Error::UnknownDeviceSecretsVersion(version));
        }
        if bytes.len() < DEVICE_SECRETS_MIN_LEN {
            return Err(D1Error::InvalidKey(
                "device secrets have the wrong length".into(),
            ));
        }
        let count_at = DEVICE_SECRETS_MIN_LEN - 4;
        let count = u32::from_be_bytes(bytes[count_at..DEVICE_SECRETS_MIN_LEN].try_into().unwrap());
        let count = usize::try_from(count)
            .ok()
            .filter(|&n| n <= MAX_TRACKED_PARTITIONS)
            .ok_or_else(|| D1Error::TooLarge("device secrets track too many partitions".into()))?;
        if bytes.len() != DEVICE_SECRETS_MIN_LEN + count * GEN_ENTRY_LEN {
            return Err(D1Error::InvalidKey(
                "device secrets have the wrong length".into(),
            ));
        }
        let mut max_gens = BTreeMap::new();
        let mut previous: Option<[u8; PARTITION_TAG_LEN]> = None;
        let (entries, rest) = bytes[DEVICE_SECRETS_MIN_LEN..].as_chunks::<GEN_ENTRY_LEN>();
        debug_assert!(rest.is_empty());
        for entry in entries {
            let tag: [u8; PARTITION_TAG_LEN] = entry[..PARTITION_TAG_LEN].try_into().unwrap();
            if previous.is_some_and(|p| p >= tag) {
                return Err(D1Error::InvalidKey(
                    "device secrets list partitions out of order or twice".into(),
                ));
            }
            previous = Some(tag);
            let gen = u32::from_be_bytes(entry[PARTITION_TAG_LEN..].try_into().unwrap());
            max_gens.insert(PartitionTag::from_bytes(tag), gen);
        }
        let mut seal = [0u8; 32];
        let mut root = [0u8; 32];
        let mut backup_id = [0u8; BACKUP_ID_LEN];
        seal.copy_from_slice(&bytes[1..33]);
        root.copy_from_slice(&bytes[33..65]);
        backup_id.copy_from_slice(&bytes[65..65 + BACKUP_ID_LEN]);
        let out = Self {
            seal_key: DeviceSealKey::from_bytes(seal),
            root: DeviceRoot::from_bytes(root),
            backup_id,
            max_gens,
        };
        zeroize::Zeroize::zeroize(&mut seal);
        zeroize::Zeroize::zeroize(&mut root);
        Ok(out)
    }

    /// The secret bytes to persist: `version(1) || seal_key(32) || device_root(32) || backup_id(16) || u32be(n) ||
    /// n x (tag(16) || u32be(max_gen))`, entries in ascending tag order.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(
            DEVICE_SECRETS_MIN_LEN + self.max_gens.len() * GEN_ENTRY_LEN,
        ));
        out.push(DEVICE_SECRETS_VERSION);
        out.extend_from_slice(&*self.seal_key.to_bytes());
        out.extend_from_slice(self.root.as_bytes());
        out.extend_from_slice(&self.backup_id);
        out.extend_from_slice(&(self.max_gens.len() as u32).to_be_bytes());
        for (tag, gen) in &self.max_gens {
            out.extend_from_slice(tag.as_bytes());
            out.extend_from_slice(&gen.to_be_bytes());
        }
        out
    }

    /// The highest writer generation this unit has recorded for `tag`, if any.
    pub fn max_gen(&self, tag: &PartitionTag) -> Option<u32> {
        self.max_gens.get(tag).copied()
    }

    /// Every recorded `(partition tag, highest generation)`, in ascending tag order.
    pub fn max_gens(&self) -> impl Iterator<Item = (PartitionTag, u32)> + '_ {
        self.max_gens.iter().map(|(tag, gen)| (*tag, *gen))
    }

    /// Record that the device was given writer generation `gen` for `tag` (read from an accepted grant, see
    /// `DeviceKeyring::granted_gen`), **and store it**: the generation is recorded on a copy, `persist` is called with the
    /// secrets as they will be (the caller writes [`DeviceSecrets::to_bytes`] where backups do not reach), and only if it
    /// succeeds do these secrets change. Raises the recorded maximum and never lowers it; returns whether it changed (an
    /// unchanged one is not stored again). A new partition beyond [`MAX_TRACKED_PARTITIONS`] is refused and changes nothing.
    ///
    /// There is no form that records without storing: an outbox signs only for a generation these secrets record, and a
    /// record that was never written back would be gone at the next reinstall, which would then look like a new unit.
    ///
    /// **`persist` is trusted.** It must make the secrets durable where they survive a reinstall (the keychain, not the
    /// application's own files) and return `Ok` only then. The crate cannot check it: a closure that returns `Ok` without
    /// writing lets a reinstall find no record of the generation, and a new unit then signs `wseq` values it has signed
    /// before.
    pub fn record_gen_persisted(
        &mut self,
        tag: PartitionTag,
        gen: u32,
        persist: impl FnOnce(&DeviceSecrets) -> D1Result<()>,
    ) -> D1Result<bool> {
        let mut next = DeviceSecrets::from_bytes(&self.to_bytes())?;
        let changed = next.record_gen(tag, gen)?;
        if changed {
            persist(&next)?;
            *self = next;
        }
        Ok(changed)
    }

    /// Record `gen` for `tag` in memory only. Crate-private: [`DeviceSecrets::record_gen_persisted`] is the public form.
    pub(crate) fn record_gen(&mut self, tag: PartitionTag, gen: u32) -> D1Result<bool> {
        if let Some(held) = self.max_gens.get_mut(&tag) {
            if *held >= gen {
                return Ok(false);
            }
            *held = gen;
            return Ok(true);
        }
        if self.max_gens.len() >= MAX_TRACKED_PARTITIONS {
            return Err(D1Error::TooLarge(
                "device secrets track too many partitions".into(),
            ));
        }
        self.max_gens.insert(tag, gen);
        Ok(true)
    }

    /// The local floor of the restore rule: whether `granted_gen` for `tag` is **greater than every
    /// generation this unit recorded** for `tag`; a partition with nothing recorded has nothing to exceed. It compares with
    /// the map in this unit only, so it does not know of a generation used after the unit was backed up. A device that was
    /// restored (see [`DeviceSecrets::restore_status`]) must not write with a key of generation `granted_gen` when this is
    /// `false`; that it is `true` is necessary, and not sufficient.
    pub fn clears_restore(&self, tag: &PartitionTag, granted_gen: u32) -> bool {
        self.max_gens
            .get(tag)
            .is_none_or(|&seen| granted_gen > seen)
    }

    /// The marker to store where backups do not reach: when this unit is created, and again after a restored device has
    /// its new writer generations.
    pub fn install_marker(&self) -> InstallMarker {
        InstallMarker(self.backup_id)
    }

    /// Whether this unit was restored from a backup, given the marker the device found where backups do not reach
    /// (`None` if there was none).
    pub fn restore_status(&self, marker: Option<&InstallMarker>) -> RestoreStatus {
        match marker {
            Some(m) if *m == self.install_marker() => RestoreStatus::Installed,
            _ => RestoreStatus::Restored,
        }
    }

    pub fn seal_key(&self) -> &DeviceSealKey {
        &self.seal_key
    }

    pub fn device_root(&self) -> &DeviceRoot {
        &self.root
    }
}

impl std::fmt::Debug for DeviceSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeviceSecrets([redacted])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    fn tag(b: u8) -> PartitionTag {
        PartitionTag::from_bytes(std::array::from_fn(|i| b.wrapping_add(i as u8)))
    }

    // Produced by `secretskat.py` (the layout written from the specification text, before this code): seal key bytes
    // `3 i`, device root `0x80 + i`, backup id `0xc0 + i`; tags `0xa0 + i` (A), `0x10 + i` (B) and `0x50 + i` (C).
    const UNIT_EMPTY_MAP: &str = "\
        02000306090c0f1215181b1e2124272a2d303336393c3f4245484b4e5154575a5d808182838485868788898a8b8c8d8e8f90\
        9192939495969798999a9b9c9d9e9fc0c1c2c3c4c5c6c7c8c9cacbcccdcecf00000000";
    // A: 7, B: 0.
    const UNIT_TWO_ENTRIES: &str = "\
        02000306090c0f1215181b1e2124272a2d303336393c3f4245484b4e5154575a5d808182838485868788898a8b8c8d8e8f90\
        9192939495969798999a9b9c9d9e9fc0c1c2c3c4c5c6c7c8c9cacbcccdcecf00000002101112131415161718191a1b1c1d1e\
        1f00000000a0a1a2a3a4a5a6a7a8a9aaabacadaeaf00000007";
    // A: u32::MAX, B: 1, C: 258.
    const UNIT_THREE_ENTRIES: &str = "\
        02000306090c0f1215181b1e2124272a2d303336393c3f4245484b4e5154575a5d808182838485868788898a8b8c8d8e8f90\
        9192939495969798999a9b9c9d9e9fc0c1c2c3c4c5c6c7c8c9cacbcccdcecf00000003101112131415161718191a1b1c1d1e\
        1f00000001505152535455565758595a5b5c5d5e5f00000102a0a1a2a3a4a5a6a7a8a9aaabacadaeafffffffff";

    /// A unit with the fixed seal key, root and backup id of the vectors above and the given map.
    fn fixed_unit(map: &[(PartitionTag, u32)]) -> DeviceSecrets {
        let mut unit = DeviceSecrets::from_bytes(&h(UNIT_EMPTY_MAP)).unwrap();
        for (t, g) in map {
            unit.record_gen(*t, *g).unwrap();
        }
        unit
    }

    #[test]
    fn the_unit_round_trips_as_one_backup_in_a_fixed_layout() {
        let mut a = DeviceSecrets::generate().unwrap();
        assert_eq!(a.to_bytes().len(), DEVICE_SECRETS_MIN_LEN);
        assert_eq!(DEVICE_SECRETS_MIN_LEN, 85);
        assert_eq!(GEN_ENTRY_LEN, 20);
        a.record_gen(tag(0xa0), 7).unwrap();
        a.record_gen(tag(0x10), 0).unwrap();
        let bytes = a.to_bytes();
        assert_eq!(bytes.len(), 85 + 2 * 20);
        assert_eq!(bytes[0], 2);
        assert_eq!(&bytes[1..33], &*a.seal_key().to_bytes());
        assert_eq!(&bytes[33..65], a.device_root().as_bytes());
        assert_eq!(&bytes[65..81], a.install_marker().as_bytes());
        assert_eq!(&bytes[81..85], &2u32.to_be_bytes());
        // Ascending tag order: 0x10.. before 0xa0...
        assert_eq!(&bytes[85..101], tag(0x10).as_bytes());
        assert_eq!(&bytes[101..105], &0u32.to_be_bytes());
        assert_eq!(&bytes[105..121], tag(0xa0).as_bytes());
        assert_eq!(&bytes[121..125], &7u32.to_be_bytes());
        let b = DeviceSecrets::from_bytes(&bytes[..]).unwrap();
        assert_eq!(b.seal_key().public(), a.seal_key().public());
        assert_eq!(b.device_root().as_bytes(), a.device_root().as_bytes());
        assert_eq!(b.install_marker(), a.install_marker());
        assert_eq!(
            b.max_gens().collect::<Vec<_>>(),
            a.max_gens().collect::<Vec<_>>()
        );
        assert_eq!(*b.to_bytes(), *bytes);
    }

    #[test]
    fn the_known_answer_units_parse_and_re_encode_byte_for_byte() {
        for (hex, entries) in [
            (UNIT_EMPTY_MAP, vec![]),
            (UNIT_TWO_ENTRIES, vec![(tag(0x10), 0), (tag(0xa0), 7)]),
            (
                UNIT_THREE_ENTRIES,
                vec![(tag(0x10), 1), (tag(0x50), 258), (tag(0xa0), u32::MAX)],
            ),
        ] {
            let bytes = h(hex);
            let unit = DeviceSecrets::from_bytes(&bytes).unwrap();
            assert_eq!(&unit.to_bytes()[..], &bytes[..]);
            assert_eq!(unit.max_gens().collect::<Vec<_>>(), entries);
            assert_eq!(bytes.len(), 85 + 20 * entries.len());
            assert_eq!(
                unit.device_root().as_bytes(),
                &std::array::from_fn::<u8, 32, _>(|i| 0x80 + i as u8)
            );
            assert_eq!(
                unit.install_marker().as_bytes(),
                &std::array::from_fn::<u8, 16, _>(|i| 0xc0 + i as u8)
            );
            assert_eq!(
                &*unit.seal_key().to_bytes(),
                &std::array::from_fn::<u8, 32, _>(|i| (i as u8).wrapping_mul(3))
            );
        }
    }

    #[test]
    fn a_version_this_code_does_not_know_is_refused_and_version_one_is_not_read() {
        let good = DeviceSecrets::generate().unwrap().to_bytes();
        for version in (0..=255u8).filter(|&v| v != DEVICE_SECRETS_VERSION) {
            let mut t = good.to_vec();
            t[0] = version;
            assert_eq!(
                DeviceSecrets::from_bytes(&t).err(),
                Some(D1Error::UnknownDeviceSecretsVersion(version)),
                "version {version}"
            );
        }
        // Version 1 (seal key, root and backup id, no map: 81 bytes) is refused, not read as "a map with nothing in it",
        // which would switch the restore rule off without a word.
        let mut v1 = vec![1u8];
        v1.extend_from_slice(&h(UNIT_EMPTY_MAP)[1..81]);
        assert_eq!(v1.len(), 81);
        assert_eq!(
            DeviceSecrets::from_bytes(&v1).err(),
            Some(D1Error::UnknownDeviceSecretsVersion(1))
        );
        // A bare 64-byte layout (seal key || root) is not read either.
        assert!(DeviceSecrets::from_bytes(&[7u8; 64]).is_err());
        let mut old = [1u8; 64];
        old[0] = 1;
        assert!(DeviceSecrets::from_bytes(&old).is_err());
    }

    #[test]
    fn a_wrong_length_or_an_inconsistent_count_is_refused() {
        let bytes = h(UNIT_THREE_ENTRIES);
        assert!(matches!(
            DeviceSecrets::from_bytes(&[]).err(),
            Some(D1Error::InvalidKey(_))
        ));
        // Every proper prefix, and a trailing byte.
        for cut in 1..bytes.len() {
            assert!(DeviceSecrets::from_bytes(&bytes[..cut]).is_err(), "{cut}");
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(DeviceSecrets::from_bytes(&longer).is_err());
        assert!(DeviceSecrets::from_bytes(&bytes).is_ok());
        // The count must be exactly the number of entries that follow.
        for wrong in [0u32, 1, 2, 4, 1000] {
            let mut t = bytes.clone();
            t[81..85].copy_from_slice(&wrong.to_be_bytes());
            assert!(DeviceSecrets::from_bytes(&t).is_err(), "count {wrong}");
        }
        // A count above the bound is refused as too large, before any length arithmetic.
        for huge in [MAX_TRACKED_PARTITIONS as u32 + 1, u32::MAX] {
            let mut t = bytes.clone();
            t[81..85].copy_from_slice(&huge.to_be_bytes());
            assert!(
                matches!(
                    DeviceSecrets::from_bytes(&t).err(),
                    Some(D1Error::TooLarge(_))
                ),
                "count {huge}"
            );
        }
    }

    #[test]
    fn the_entries_must_be_in_strictly_ascending_tag_order() {
        let bytes = h(UNIT_THREE_ENTRIES);
        let entry = |i: usize| bytes[85 + 20 * i..85 + 20 * (i + 1)].to_vec();
        let with = |order: &[usize]| {
            let mut t = bytes[..85].to_vec();
            t[81..85].copy_from_slice(&(order.len() as u32).to_be_bytes());
            for &i in order {
                t.extend_from_slice(&entry(i));
            }
            t
        };
        assert!(DeviceSecrets::from_bytes(&with(&[0, 1, 2])).is_ok());
        for bad in [
            &[1, 0, 2][..],
            &[0, 2, 1],
            &[2, 1, 0],
            &[0, 0, 1],
            &[0, 1, 1],
            &[1, 1],
        ] {
            assert!(DeviceSecrets::from_bytes(&with(bad)).is_err(), "{bad:?}");
        }
        // The same tag twice with different generations is no more acceptable.
        let mut dup = with(&[0, 1]);
        dup[85 + 20 + 20 - 1] ^= 1;
        let mut twice = with(&[0, 0]);
        twice[85 + 20 + 19] ^= 1;
        assert!(DeviceSecrets::from_bytes(&twice).is_err());
        assert!(DeviceSecrets::from_bytes(&dup).is_ok());
    }

    #[test]
    fn the_map_is_bounded_when_read_and_when_recorded() {
        let mut unit = fixed_unit(&[]);
        for i in 0..MAX_TRACKED_PARTITIONS {
            let mut t = [0u8; 16];
            t[..8].copy_from_slice(&(i as u64).to_be_bytes());
            assert!(unit
                .record_gen(PartitionTag::from_bytes(t), i as u32)
                .unwrap());
        }
        let bytes = unit.to_bytes();
        assert_eq!(bytes.len(), 85 + 20 * MAX_TRACKED_PARTITIONS);
        let again = DeviceSecrets::from_bytes(&bytes).unwrap();
        assert_eq!(again.max_gens().count(), MAX_TRACKED_PARTITIONS);
        // One partition too many is refused, and changes nothing; one already tracked can still be raised.
        let extra = PartitionTag::from_bytes([0xee; 16]);
        assert!(matches!(
            unit.record_gen(extra, 1),
            Err(D1Error::TooLarge(_))
        ));
        assert_eq!(unit.max_gen(&extra), None);
        assert_eq!(unit.max_gens().count(), MAX_TRACKED_PARTITIONS);
        let first = unit.max_gens().next().unwrap().0;
        assert!(unit.record_gen(first, 5000).unwrap());
        // Reading a unit with one entry too many (a valid-looking one) is refused too.
        let mut t = bytes.to_vec();
        t[81..85].copy_from_slice(&(MAX_TRACKED_PARTITIONS as u32 + 1).to_be_bytes());
        t.extend_from_slice(&[0xff; 16]);
        t.extend_from_slice(&0u32.to_be_bytes());
        assert!(matches!(
            DeviceSecrets::from_bytes(&t).err(),
            Some(D1Error::TooLarge(_))
        ));
    }

    #[test]
    fn recording_a_generation_raises_the_maximum_and_never_lowers_it() {
        let mut unit = fixed_unit(&[]);
        let t = tag(0x20);
        assert_eq!(unit.max_gen(&t), None);
        assert!(unit.record_gen(t, 3).unwrap());
        assert_eq!(unit.max_gen(&t), Some(3));
        // Not a change: equal, lower, zero.
        for gen in [3, 2, 0] {
            assert!(!unit.record_gen(t, gen).unwrap(), "{gen}");
            assert_eq!(unit.max_gen(&t), Some(3));
        }
        assert!(unit.record_gen(t, 4).unwrap());
        assert!(unit.record_gen(t, u32::MAX).unwrap());
        assert!(!unit.record_gen(t, u32::MAX).unwrap());
        // Generation 0 is a generation: recording it for a new partition changes the unit.
        let z = tag(0x30);
        assert!(unit.record_gen(z, 0).unwrap());
        assert_eq!(unit.max_gen(&z), Some(0));
        assert_eq!(unit.max_gens().count(), 2);
        // Other partitions are untouched.
        assert_eq!(unit.max_gen(&tag(0x40)), None);
    }

    #[test]
    fn the_local_floor_asks_for_a_generation_above_every_one_the_backup_recorded() {
        let unit = fixed_unit(&[(tag(0x20), 5), (tag(0x30), 0), (tag(0x40), u32::MAX)]);
        let restored = DeviceSecrets::from_bytes(&unit.to_bytes()[..]).unwrap();
        assert_eq!(restored.restore_status(None), RestoreStatus::Restored);
        for (t, gen, clears) in [
            (tag(0x20), 0, false),
            (tag(0x20), 4, false),
            (tag(0x20), 5, false),
            (tag(0x20), 6, true),
            (tag(0x20), u32::MAX, true),
            (tag(0x30), 0, false),
            (tag(0x30), 1, true),
            (tag(0x40), 0, false),
            (tag(0x40), u32::MAX - 1, false),
            (tag(0x40), u32::MAX, false),
            // Nothing recorded for the partition: nothing to exceed.
            (tag(0x50), 0, true),
        ] {
            assert_eq!(restored.clears_restore(&t, gen), clears, "{t} gen {gen}");
        }
    }

    #[test]
    fn a_unit_with_no_marker_or_another_units_marker_is_restored() {
        let unit = DeviceSecrets::generate().unwrap();
        let marker = unit.install_marker();
        assert_eq!(unit.restore_status(Some(&marker)), RestoreStatus::Installed);
        // The device was wiped and the unit came back from a backup: the marker, kept outside the backup, is gone.
        let restored = DeviceSecrets::from_bytes(&unit.to_bytes()[..]).unwrap();
        assert_eq!(restored.restore_status(None), RestoreStatus::Restored);
        // The backup restored onto an installation that holds another unit's marker.
        let other = DeviceSecrets::generate().unwrap();
        assert_ne!(other.install_marker(), marker);
        assert_eq!(
            restored.restore_status(Some(&other.install_marker())),
            RestoreStatus::Restored
        );
        // An unwiped installation keeps its marker through a restart that reads the same unit back.
        assert_eq!(
            restored.restore_status(Some(&marker)),
            RestoreStatus::Installed
        );
        // A re-enrolled unit is a new unit: the old marker no longer matches it, and it starts with no generations.
        let mut unit = unit;
        unit.record_gen(tag(1), 9).unwrap();
        let again = unit.re_enrolled().unwrap();
        assert_eq!(again.restore_status(Some(&marker)), RestoreStatus::Restored);
        assert_eq!(
            again.restore_status(Some(&again.install_marker())),
            RestoreStatus::Installed
        );
        assert_eq!(again.max_gens().count(), 0);
        assert_eq!(format!("{marker:?}"), "InstallMarker(..)");
    }

    #[test]
    fn every_unit_has_its_own_backup_id() {
        let ids: std::collections::BTreeSet<_> = (0..32)
            .map(|_| {
                *DeviceSecrets::generate()
                    .unwrap()
                    .install_marker()
                    .as_bytes()
            })
            .collect();
        assert_eq!(ids.len(), 32);
        assert!(!ids.contains(&[0u8; 16]));
    }

    #[test]
    fn every_enrolment_draws_a_new_root_and_re_enrolment_draws_a_new_seal_key_too() {
        let a = DeviceSecrets::generate().unwrap();
        let b = DeviceSecrets::generate().unwrap();
        assert_ne!(a.device_root().as_bytes(), b.device_root().as_bytes());
        assert_ne!(a.seal_key().public(), b.seal_key().public());
        assert_ne!(a.device_root().as_bytes(), &[0u8; 32]);

        let (seal, old_root) = (a.seal_key().public(), *a.device_root().as_bytes());
        let again = a.re_enrolled().unwrap();
        assert_ne!(again.seal_key().public(), seal);
        assert_ne!(again.device_root().as_bytes(), &old_root);
        let (seal2, root2) = (again.seal_key().public(), *again.device_root().as_bytes());
        let third = again.re_enrolled().unwrap();
        assert_ne!(third.seal_key().public(), seal2);
        assert_ne!(third.seal_key().public(), seal);
        assert_ne!(third.device_root().as_bytes(), &old_root);
        assert_ne!(third.device_root().as_bytes(), &root2);
    }

    #[test]
    fn it_prints_nothing() {
        let a = DeviceSecrets::generate().unwrap();
        assert_eq!(format!("{a:?}"), "DeviceSecrets([redacted])");
        assert_eq!(format!("{:?}", a.device_root()), "DeviceRoot([redacted])");
    }
}
