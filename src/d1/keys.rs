//! Key hierarchy: `K_realm` -> `K_epoch(partition, epoch)` -> per-block `K_dek`; plus per-device wrapping.
//!
//! All derivations use `blake3::derive_key` (a domain-separated KDF; BLAKE3 is already this crate's hash). Every key type
//! zeroizes on drop and prints as `[redacted]`.

use super::crypto::{put_lp, random_array};
use super::error::D1Result;
use zeroize::{Zeroize, ZeroizeOnDrop};

const CTX_EPOCH: &str = "benixos-d1 v1 partition epoch key";
const CTX_WRAP: &str = "benixos-d1 v1 device wrap key";
const CTX_REALM_WRAP: &str = "benixos-d1 v1 realm recovery wrap key";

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
    /// Realm root key. Never leaves the realm holder except inside a Recovery Card wrap.
    KRealm
);
secret_type!(
    /// Per-(partition, epoch) key. Needed, together with the device's own secret, to unwrap a block's DEK.
    KEpoch
);
secret_type!(
    /// Per-block data-encryption key.
    KDek
);
secret_type!(
    /// A device's own wrap secret, provisioned at enrolment. Independent of the realm: holding it alone unlocks nothing.
    DeviceWrapSecret
);
secret_type!(
    /// Derived from `K_epoch` alone (no device secret); wraps a block's `K_dek` for disaster recovery from `K_realm`.
    RealmWrapKey
);
secret_type!(
    /// Derived from `K_epoch` + the device secret + the device id; the key that actually wraps a `K_dek`.
    DeviceWrapKey
);

/// 32 random bytes from the OS RNG (for signing-key seeds and the like).
pub fn random_bytes32() -> D1Result<[u8; 32]> {
    random_array::<32>()
}

/// `K_epoch = KDF(K_realm, partition_id, epoch_id)`.
pub fn derive_epoch_key(realm: &KRealm, partition_id: &str, epoch_id: u64) -> KEpoch {
    let mut material = Vec::with_capacity(32 + 4 + partition_id.len() + 8);
    material.extend_from_slice(realm.as_bytes());
    put_lp(&mut material, partition_id.as_bytes());
    material.extend_from_slice(&epoch_id.to_be_bytes());
    let out = blake3::derive_key(CTX_EPOCH, &material);
    material.zeroize();
    KEpoch(out)
}

/// `W = KDF(K_epoch, device_wrap_secret, device_id)`. Needing **both** secrets is what makes revocation forward-only:
/// a revoked device keeps its own secret but cannot derive a later epoch's `K_epoch`.
pub fn derive_device_wrap_key(
    k_epoch: &KEpoch,
    secret: &DeviceWrapSecret,
    device_id: &str,
) -> DeviceWrapKey {
    let mut material = Vec::with_capacity(64 + 4 + device_id.len());
    material.extend_from_slice(k_epoch.as_bytes());
    material.extend_from_slice(secret.as_bytes());
    put_lp(&mut material, device_id.as_bytes());
    let out = blake3::derive_key(CTX_WRAP, &material);
    material.zeroize();
    DeviceWrapKey(out)
}

/// `R = KDF(K_epoch)` under a dedicated context, distinct from every device wrap key. Anyone who can recompute
/// `K_epoch` (that is, whoever holds `K_realm`) can derive it, so a block stays readable with **zero** surviving devices.
pub fn derive_realm_wrap_key(k_epoch: &KEpoch) -> RealmWrapKey {
    RealmWrapKey(blake3::derive_key(CTX_REALM_WRAP, k_epoch.as_bytes()))
}
