//! # D-1: encrypted blocks, partition hierarchy, signed CAS heads, secrets and recovery
//!
//! Wave 2B W2B-3 (spec `storage-kit-encrypted-mutable-store-spec-2026-12-14`, DJ rulings `3.1A`, `3.2A`, `3.3A`,
//! `3.4A+seam`). Additive: nothing in the frozen engine surface changed, and the root re-exports are untouched. Unsafe
//! code is forbidden in this module and everything under it.
//!
//! | Module | Ruling | What |
//! |---|---|---|
//! | [`keys`] | | `K_realm` -> `K_epoch` -> `K_dek`, per-device wrap keys, all `ZeroizeOnDrop` |
//! | [`block`] | | [`block::D1Block`]: XChaCha20-Poly1305 envelope, per-device wrapped DEKs, canonical bytes + BLAKE3 hash |
//! | [`partition`] | `3.1A` | `person:<id>/private`, `household/<name>`, `household/stewardship`; lazy epoch rotation; re-key; export |
//! | [`mutable`] | `3.2A` | Ed25519-signed CAS heads with conflict quarantine under `.conflicts/<key>/<record_hash>` |
//! | [`secrets`] | `3.3A` | one [`block::D1Block`] per secret, each its own CAS key `secret/<name>` |
//! | [`recovery`] | `3.4A+seam` | printed Recovery Card (split QR + checksummed code, or one self-contained offline QR) and the zero-knowledge escrow trait |
//!
//! ## Disaster recovery
//! Every block carries a realm-recovery wrap of its `K_dek`, so `K_realm` alone (recovered from a printed card) opens
//! every block of every epoch via [`partition::PartitionState::open_with_realm`], with no surviving device.
//!
//! ## Name note
//! `storage_kit::MutableStore` (the old string-keyed trait in [`crate::store`]) is untouched. The signed store here is
//! [`mutable::CasMutableStore`], reached only through this module.
//!
//! ## Dependency note (RUSTSEC-2026-0620)
//! `ed25519-dalek 3` brings `curve25519-dalek 5.x`. There is deliberately **no** X25519 dependency: device key wrapping
//! is symmetric, keyed by `K_epoch` *and* a per-device wrap secret, so a revoked device (which keeps its own secret and
//! old epoch keys) still cannot unwrap anything written at a later epoch.

pub mod block;
pub(crate) mod crypto;
pub mod error;
pub mod keys;
pub mod mutable;
pub mod partition;
pub mod recovery;
pub mod secrets;

pub mod cert;
pub mod seal;

pub use block::{D1Block, RealmWrap, WrappedDeviceKey};
pub use error::{D1Error, D1Result};
pub use keys::{
    derive_device_wrap_key, derive_epoch_key, derive_realm_wrap_key, random_bytes32, DeviceWrapKey,
    DeviceWrapSecret, KDek, KEpoch, KRealm, RealmWrapKey,
};
pub use mutable::{CasHead, CasMutableStore, CasResult, CasUpdate};
pub use partition::{
    export_partition_bundle, import_partition_bundle, rekey_block, BundleKey, ImportedPartition,
    PartitionBundle, PartitionKind, PartitionState,
};
pub use recovery::{
    InMemoryEscrow, KeyPurpose, RecoveryCard, RecoveryEscrowProvider, WrappedRecovery, QR_PREFIX,
    STANDALONE_QR_PREFIX, WRAPPED_VERSION,
};
pub use secrets::SecretStore;

pub use cert::{
    CertAdded, CertAlert, CertStatus, CertStore, RealmRoot, SharedCertStore, StewardCert,
    StewardCertRevocation, StewardSigner, REALM_ID_LEN, STEWARD_CERT_LEN,
    STEWARD_CERT_REVOCATION_LEN,
};
pub use seal::{DeviceSealKey, DeviceSealPublic};
