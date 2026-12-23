//! Key hierarchy: `K_realm` -> `K_epoch(partition, epoch)` -> per-block `K_dek`.
//!
//! `K_realm` is held by the steward and the Recovery Card only. A device holds the `K_epoch` values the steward granted it
//! (see [`super::grant`]) and nothing above them: the derivation is one-way, so a `K_epoch` reveals neither `K_realm`,
//! nor another epoch, nor another partition's key. All derivations use `blake3::derive_key` (a domain-separated KDF;
//! BLAKE3 is already this crate's hash). Every key type zeroizes on drop and prints as `[redacted]`.

use super::crypto::{put_lp, random_array};
use super::error::{D1Error, D1Result};
use super::partition::PartitionKind;
use zeroize::{Zeroize, ZeroizeOnDrop};

const CTX_DEK_WRAP: &str = "benixos-d1 v4 dek wrap";
const CTX_TAG: &str = "benixos-d1 v4 partition tag";
const CTX_EPOCH_TAGGED: &str = "benixos-d1 v4 epoch key";

/// Length in bytes of a [`PartitionTag`].
pub const PARTITION_TAG_LEN: usize = 16;

macro_rules! secret_type {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        #[derive(Clone, Zeroize, ZeroizeOnDrop)]
        pub struct $name([u8; 32]);

        impl $name {
            pub fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }
            pub fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }
            /// A fresh uniformly random key from the OS RNG.
            pub fn generate() -> D1Result<Self> {
                Ok(Self(random_array::<32>()?))
            }
        }

        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($name), "([redacted])"))
            }
        }
    };
}

secret_type!(
    /// Realm root key. Held by the steward only; leaves it only inside a Recovery Card wrap. Never given to a device.
    KRealm
);
secret_type!(
    /// Per-(partition, epoch) key. Whoever holds it can open every block of that partition and epoch, and nothing else.
    KEpoch
);
secret_type!(
    /// Per-block data-encryption key.
    KDek
);
secret_type!(
    /// A device's own root secret: 32 random bytes drawn on the device when it enrols and kept with its seal key (see
    /// [`super::device::DeviceSecrets`]). It never leaves the device and is the input of every per-partition writer key
    /// ([`super::writer::derive_writer_key`]). A device draws a **new** one at every (re-)enrolment.
    DeviceRoot
);
secret_type!(
    /// Derived from `K_epoch` alone; wraps a block's `K_dek`. Whoever holds `K_epoch` (a granted device, or the realm
    /// holder who derives it) can unwrap it, which is also what lets `K_realm` alone recover every block.
    RealmWrapKey
);

/// 32 random bytes from the OS RNG (for signing-key seeds and the like).
pub fn random_bytes32() -> D1Result<[u8; 32]> {
    random_array::<32>()
}

/// `W = KDF(K_epoch)` under a dedicated context: the key that wraps a block's `K_dek`. Anyone who holds or can recompute
/// `K_epoch` can derive it, so a block stays readable with **zero** surviving devices as long as `K_realm` survives.
pub fn derive_realm_wrap_key(k_epoch: &KEpoch) -> RealmWrapKey {
    RealmWrapKey(blake3::derive_key(CTX_DEK_WRAP, k_epoch.as_bytes()))
}

/// An opaque 16-byte partition label: a keyed function of the partition name that does not reveal the name.
///
/// ```text
/// tag(name) = BLAKE3::derive_key("benixos-d1 v4 partition tag", K_realm || lp(name))[0..16]
/// ```
///
/// where `lp` is a `u32` big-endian length prefix and `name` is the canonical partition id. The tag depends only on the realm key and the name, so it is stable
/// for the life of `K_realm`, and it can be recomputed from `K_realm` alone. It is a label, not a secret: it is meant to
/// be stored and sent in the clear. It names the partition to whoever already knows which partition they mean, and to
/// nobody else.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PartitionTag([u8; PARTITION_TAG_LEN]);

impl PartitionTag {
    pub fn from_bytes(bytes: [u8; PARTITION_TAG_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; PARTITION_TAG_LEN] {
        &self.0
    }

    /// Lower-case hex, 32 characters.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl std::fmt::Display for PartitionTag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl std::fmt::Debug for PartitionTag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PartitionTag({})", self.to_hex())
    }
}

/// The opaque tag of the partition `kind` under `realm` (see [`PartitionTag`] for the derivation, with `name` the kind's
/// canonical id, [`PartitionKind::id`]).
///
/// The input is the canonical kind, not a free string, so one partition has one tag: `person:PERSON_A/private` is not a
/// partition, and `person:person_a/private` is. [`PartitionKind`]'s constructors only build canonical values, but its variants
/// are public, so the value is re-parsed here and anything that does not survive the round trip is
/// [`D1Error::InvalidPartition`] (and no tag is produced).
pub fn derive_partition_tag(realm: &KRealm, kind: &PartitionKind) -> D1Result<PartitionTag> {
    let name = kind.id();
    if PartitionKind::parse(&name)? != *kind {
        return Err(D1Error::InvalidPartition(
            "partition kind is not in canonical form".into(),
        ));
    }
    let mut material = Vec::with_capacity(32 + 4 + name.len());
    material.extend_from_slice(realm.as_bytes());
    put_lp(&mut material, name.as_bytes());
    let mut out = blake3::derive_key(CTX_TAG, &material);
    material.zeroize();
    let mut tag = [0u8; PARTITION_TAG_LEN];
    tag.copy_from_slice(&out[..PARTITION_TAG_LEN]);
    out.zeroize();
    Ok(PartitionTag(tag))
}

/// The epoch key of the partition labelled `tag` at `epoch_id` (steward and recovery only).
///
/// ```text
/// K_epoch(tag, n) = BLAKE3::derive_key("benixos-d1 v4 epoch key", K_realm || tag || u64be(n))
/// ```
///
/// Every field has a fixed width, so the input is unambiguous. As with every key in this module the result is one-way: it
/// does not reveal `K_realm`, the tag, or any other epoch's key.
pub fn derive_epoch_key_for_tag(realm: &KRealm, tag: &PartitionTag, epoch_id: u64) -> KEpoch {
    let mut material = Vec::with_capacity(32 + PARTITION_TAG_LEN + 8);
    material.extend_from_slice(realm.as_bytes());
    material.extend_from_slice(tag.as_bytes());
    material.extend_from_slice(&epoch_id.to_be_bytes());
    let out = blake3::derive_key(CTX_EPOCH_TAGGED, &material);
    material.zeroize();
    KEpoch(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::d1::error::D1Error;

    fn realm_seq() -> KRealm {
        KRealm::from_bytes(std::array::from_fn(|i| i as u8))
    }

    fn realm_a5() -> KRealm {
        KRealm::from_bytes([0xa5; 32])
    }

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    fn kind(id: &str) -> PartitionKind {
        PartitionKind::parse(id).unwrap()
    }

    // Known answers. They were produced by a separate program (a from-the-specification BLAKE3 in another language) that
    // builds the key material by hand from the layout in the rustdoc above, not by these functions.
    #[test]
    fn partition_tag_known_answers() {
        let cases: [(&KRealm, &str, &str); 8] = [
            (
                &realm_seq(),
                "person:dj/private",
                "994f25baf75cc3d6ccbdc4ee5d2ed885",
            ),
            (
                &realm_seq(),
                "household/stewardship",
                "0bd90afb4f544927ed784ee2dbe7a348",
            ),
            (
                &realm_seq(),
                "household/media",
                "0ee1570998073849265dcda74c383380",
            ),
            (
                &realm_seq(),
                "person:a/private",
                "a640807cac39c6107ad3118e079aea57",
            ),
            (
                &realm_a5(),
                "person:dj/private",
                "a75e2877ad5fa58bf10412dd959b640e",
            ),
            (
                &realm_a5(),
                "household/stewardship",
                "8e77f2261b373a25ba2f4b9db9b04deb",
            ),
            (
                &realm_a5(),
                "household/media",
                "8f9ad525104930ebfbb67454bef9b445",
            ),
            (
                &realm_a5(),
                "person:a/private",
                "612f7e5d9696c0babce472f5f49203f4",
            ),
        ];
        for (realm, name, want) in cases {
            let tag = derive_partition_tag(realm, &kind(name)).unwrap();
            assert_eq!(tag.as_bytes().as_slice(), h(want), "{name}");
            assert_eq!(tag.to_hex(), want);
        }
    }

    #[test]
    fn tagged_epoch_key_known_answers() {
        let tag = |r: &KRealm, n: &str| derive_partition_tag(r, &kind(n)).unwrap();
        let (r1, r2) = (realm_seq(), realm_a5());
        #[rustfmt::skip]
        let cases: [(&KRealm, PartitionTag, u64, &str); 8] = [
            (&r1, tag(&r1, "person:dj/private"), 0, "8c5700fb82df7a0a6a6648f07c5856029a2613b3d4ae8d2736131ad65718f319"),
            (&r1, tag(&r1, "person:dj/private"), 1, "dd4e17a7a8d05c34db57c63e2625a0e14e63b1b8dfff4a34ce7a26d06dead431"),
            (&r1, tag(&r1, "person:dj/private"), 2, "f4b73c3295838afb4e8afa07d3efab2b91fa12a69d391ede0def16b131afbef8"),
            (&r1, tag(&r1, "person:dj/private"), u64::MAX, "76e947f288f344852860bea3370810c235b2c5697dbca2ddcd81202f973b2032"),
            (&r1, tag(&r1, "household/stewardship"), 1, "c83ed48c8b073df5c9ff7427125336a2de40b0dc8561949be4d29313351e33ab"),
            (&r1, tag(&r1, "household/media"), 2, "ddbf45aa7d9ccd0dc67f63eace56faf25705ba7e119de07af5d629e8cd9db9f4"),
            (&r2, tag(&r2, "person:dj/private"), 1, "6ff752e6db69a891c44712e7d34835487811d63db2d5120b88352ac7b04f2c4b"),
            (&r2, tag(&r2, "household/media"), u64::MAX, "91e63c1fa97af8704479423b0477103b4e90162dc78a415847e1a44684964d1a"),
        ];
        for (realm, tag, n, want) in cases {
            let k = derive_epoch_key_for_tag(realm, &tag, n);
            assert_eq!(k.as_bytes().as_slice(), h(want), "{tag} epoch {n}");
        }
    }

    #[test]
    fn dek_wrap_key_known_answer() {
        let k = KEpoch::from_bytes(std::array::from_fn(|i| i as u8));
        assert_eq!(
            derive_realm_wrap_key(&k).as_bytes().as_slice(),
            h("042d8e407dafe67f78ec1593168f2ac4a822e9a7b88e2cf350c7dcb9168219c1")
        );
    }

    #[test]
    fn one_partition_has_one_tag() {
        let r = realm_seq();
        let tag = derive_partition_tag(&r, &kind("person:person-a/private")).unwrap();
        // The constructors only build canonical kinds, and parse refuses every spelling of a partition but one.
        assert!(PartitionKind::person_private("PERSON-A").is_err());
        assert!(PartitionKind::parse("person:PERSON-A/private").is_err());
        assert_eq!(
            derive_partition_tag(&r, &PartitionKind::person_private("person-a").unwrap()).unwrap(),
            tag
        );
        // The variants are public, so a caller can still build a value no constructor would: it gets no tag at all
        // rather than a second tag for the same person.
        for bad in [
            PartitionKind::PersonPrivate("PERSON-A".into()),
            PartitionKind::PersonPrivate("person-a ".into()),
            PartitionKind::PersonPrivate(String::new()),
            PartitionKind::PersonPrivate("a".repeat(65)),
            PartitionKind::PersonPrivate("a/private".into()),
            PartitionKind::HouseholdShared("Media".into()),
            // Same id as `HouseholdStewardship`: the one tag for that partition comes from the one kind.
            PartitionKind::HouseholdShared("stewardship".into()),
        ] {
            assert!(
                matches!(
                    derive_partition_tag(&r, &bad),
                    Err(D1Error::InvalidPartition(_))
                ),
                "{bad:?}"
            );
        }
        // The longest slug is accepted and stays inside the tag input bound.
        assert!(
            derive_partition_tag(&r, &PartitionKind::person_private(&"a".repeat(64)).unwrap())
                .is_ok()
        );
    }

    #[test]
    fn every_input_bit_changes_the_output() {
        let r = realm_seq();
        let k = kind("person:person-a/private");
        let tag = derive_partition_tag(&r, &k).unwrap();
        let key = derive_epoch_key_for_tag(&r, &tag, 7);
        for bit in 0..256 {
            let mut b = *r.as_bytes();
            b[bit / 8] ^= 1 << (bit % 8);
            let r2 = KRealm::from_bytes(b);
            assert_ne!(derive_partition_tag(&r2, &k).unwrap(), tag);
            assert_ne!(
                derive_epoch_key_for_tag(&r2, &tag, 7).as_bytes(),
                key.as_bytes()
            );
        }
        for bit in 0..(PARTITION_TAG_LEN * 8) {
            let mut b = *tag.as_bytes();
            b[bit / 8] ^= 1 << (bit % 8);
            let other = PartitionTag::from_bytes(b);
            assert_ne!(
                derive_epoch_key_for_tag(&r, &other, 7).as_bytes(),
                key.as_bytes()
            );
        }
        for bit in 0..64 {
            assert_ne!(
                derive_epoch_key_for_tag(&r, &tag, 7 ^ (1u64 << bit)).as_bytes(),
                key.as_bytes()
            );
        }
    }

    #[test]
    fn derivations_are_domain_separated() {
        let r = realm_seq();
        let k = kind("person:person-a/private");
        let tag = derive_partition_tag(&r, &k).unwrap();
        let tagged = derive_epoch_key_for_tag(&r, &tag, 1);
        // The tag is not a prefix of any epoch key, and neither is the wrap key of one.
        assert_ne!(&tagged.as_bytes()[..PARTITION_TAG_LEN], tag.as_bytes());
        assert_ne!(derive_realm_wrap_key(&tagged).as_bytes(), tagged.as_bytes());
        // A key is not its own input: using an epoch key as a realm key gives unrelated outputs.
        let as_realm = KRealm::from_bytes(*tagged.as_bytes());
        assert_ne!(derive_partition_tag(&as_realm, &k).unwrap(), tag);
        assert_ne!(
            derive_epoch_key_for_tag(&as_realm, &tag, 2).as_bytes(),
            derive_epoch_key_for_tag(&r, &tag, 2).as_bytes()
        );
    }

    #[test]
    fn distinct_names_and_epochs_give_distinct_outputs() {
        let r = realm_seq();
        let mut tags = std::collections::BTreeSet::new();
        for i in 0..2000u32 {
            // Includes ids that are prefixes of one another.
            let id = format!("{}{}", "a".repeat((i % 50) as usize + 1), i);
            let k = PartitionKind::person_private(&id).unwrap();
            assert!(tags.insert(derive_partition_tag(&r, &k).unwrap()));
        }
        for (a, b) in [("a", "aa"), ("ab", "abc"), ("a-b", "a_b")] {
            assert_ne!(
                derive_partition_tag(&r, &PartitionKind::household_shared(a).unwrap()).unwrap(),
                derive_partition_tag(&r, &PartitionKind::household_shared(b).unwrap()).unwrap()
            );
        }
        let tag = derive_partition_tag(&r, &kind("household/p")).unwrap();
        let mut keys = std::collections::BTreeSet::new();
        for n in 0..2000u64 {
            assert!(keys.insert(*derive_epoch_key_for_tag(&r, &tag, n).as_bytes()));
        }
    }

    #[test]
    fn tag_formats_as_hex_and_keys_stay_redacted() {
        let r = realm_seq();
        let tag = derive_partition_tag(&r, &kind("household/media")).unwrap();
        assert_eq!(format!("{tag}"), "0ee1570998073849265dcda74c383380");
        assert_eq!(
            format!("{tag:?}"),
            "PartitionTag(0ee1570998073849265dcda74c383380)"
        );
        let k = derive_epoch_key_for_tag(&r, &tag, 1);
        assert_eq!(format!("{k:?}"), "KEpoch([redacted])");
    }
}
