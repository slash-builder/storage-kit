//! # D-1: encrypted blocks, partition hierarchy, signed CAS records, writer lists and recovery
//!
//! Additive to the engine: the root re-exports are untouched, and everything here is reached through `storage_kit::d1`.
//! Unsafe code is forbidden in this module and everything under it. The design is in `docs/d1-key-distribution.md`.
//!
//! | Module | What |
//! |---|---|
//! | [`keys`] | `K_realm` -> `K_epoch` -> `K_dek`, all `ZeroizeOnDrop`; `K_realm` is the steward's alone; [`keys::PartitionTag`], the opaque partition label |
//! | [`seal`] | X25519 device seal keys and the one HPKE (RFC 9180) entry point |
//! | [`attest`] | [`attest::SealKeyAttestation`]: a device's identity key signs its seal public key at enrolment; the steward enrols nothing unattested |
//! | [`device`] | [`device::DeviceSecrets`]: a device's seal key and device root, kept and backed up as one unit |
//! | [`writer`] | per-partition writer keys derived from the device root ([`writer::derive_writer_key`]) and the registration that proves one is the device's |
//! | [`cert`] | [`cert::RealmRoot`] (the one key a device pins) and [`cert::StewardCert`] (the realm root's signature over the steward's signing key and seal key, identified by serial), [`cert::StewardCertRevocation`] and [`cert::CertStore`] and [`cert::SharedCertStore`] (the one set of certificate facts a replica's keyring and partition stores share) |
//! | [`grant`] | [`grant::EpochGrant`] (format 2: anonymous, steward-signed, HPKE-sealed `K_epoch` with the partition name inside) and [`grant::DeviceKeyring`] |
//! | [`block`] | [`block::D1Block`] (format 4): padded XChaCha20-Poly1305 envelope naming its partition by opaque tag only, one key wrap opened by `K_epoch`, canonical bytes + BLAKE3 hash |
//! | [`pad`] | Padmé padding of plaintext blocks, with a strict canonical check on the way back |
//! | [`partition`] | `person:<id>/private`, `household/<name>`, `household/stewardship`; epoch rotation and revocation as grants; re-key; export |
//! | [`mutable`] | [`mutable::CasUpdate`]: the Ed25519-signed CAS record (format 2: tag, `key_id`, `rev`, `epoch`, `wseq`, parents, target block, writer public key) |
//! | [`head`] | [`head::CasMutableStore`]: admission, floor, head and conflicts of every key as pure functions of the facts held; replication; the reading-side freshness check |
//! | [`outbox`] | [`outbox::Outbox`]: the device's persisted write counter and signed, unpublished writes, so that a `wseq` is never signed twice |
//! | [`restore`] | [`restore::RestoreRequest`] and [`restore::RestoreGrant`]: a restored device gets a new writer generation from the steward, bound to its own nonce |
//! | [`secrets`] | one [`block::D1Block`] per secret, each its own CAS key (a random [`secrets::SecretId`]) |
//! | [`writer_list`] | [`writer_list::WriterList`]: the steward-signed list of writer keys for one partition at one epoch |
//! | [`recovery`] | printed Recovery Card (split QR + checksummed code, or one self-contained offline QR) and the zero-knowledge escrow trait |
//!
//! ## Disaster recovery
//! Every block carries one wrap of its `K_dek` keyed from its `K_epoch`, and the realm holder derives any `K_epoch`, so
//! `K_realm` alone (recovered from a printed card) opens every block of every epoch via
//! [`partition::PartitionState::open_with_realm`], with no surviving device. Devices hold epoch keys, never `K_realm`;
//! see `docs/d1-key-distribution.md` in the repository.
//!
//! ## Name note
//! `storage_kit::MutableStore` (the string-keyed trait in [`crate::store`]) is untouched. The signed store here is
//! [`head::CasMutableStore`], reached only through this module.
//!
//! ## Dependency note (RUSTSEC-2026-0620)
//! The advisory covers `curve25519-dalek` 1.1.0 through 5.0.0 (AVX-512 backend) and is fixed in 5.1.0; the x-only
//! multiplication X25519 uses is not affected. `Cargo.toml` therefore requires `curve25519-dalek >= 5.1.0`, and device
//! keys are distributed with HPKE to X25519 public keys ([`seal`], [`grant`]).

pub mod attest;
pub mod block;
pub mod cert;
pub(crate) mod crypto;
pub mod device;
pub mod error;
pub mod grant;
pub mod head;
pub mod keys;
pub mod mutable;
pub mod outbox;
pub mod pad;
pub mod partition;
pub mod recovery;
pub mod restore;
pub mod seal;
pub mod secrets;
pub mod writer;
pub mod writer_list;

/// The Ed25519 types of this module's API, re-exported so that a consumer builds a realm root, a steward or a device (in
/// production and in tests) with the version of `ed25519-dalek` this crate was built against and without naming that crate:
/// [`StewardSigner::new`], [`StewardCert::issue`], [`RealmRoot::new`], [`SealKeyAttestation`] and the
/// [`IdentityRoster`] take and return them.
///
/// These are the `ed25519-dalek` types, so **a major version bump of `ed25519-dalek` is a breaking release of this crate**
/// (as it already is for the signatures of the functions above): the re-export makes that visible, it does not add to it.
pub mod ed25519 {
    pub use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
}

pub use attest::{
    EnrolChallenge, IdentityRoster, SealKeyAttestation, ENROL_CHALLENGE_LEN,
    SEAL_KEY_ATTESTATION_LEN,
};
pub use block::{D1Block, RealmWrap};
pub use cert::{
    CertAdded, CertAlert, CertStatus, CertStore, RealmRoot, SharedCertStore, StewardCert,
    StewardCertRevocation, StewardSigner, REALM_ID_LEN, STEWARD_CERT_LEN,
    STEWARD_CERT_REVOCATION_LEN,
};
pub use device::{
    DeviceSecrets, InstallMarker, RestoreStatus, BACKUP_ID_LEN, DEVICE_SECRETS_MIN_LEN,
    DEVICE_SECRETS_VERSION, GEN_ENTRY_LEN, MAX_TRACKED_PARTITIONS,
};
pub use error::{D1Error, D1Result};
pub use grant::{
    DeviceKeyring, EpochGrant, GrantOutcome, GrantReport, GrantSpec, OpenedGrant, RevocationEffect,
    GRANT_VERSION, MAX_AUTHENTIC_GRANTS, MAX_CANDIDATE_GRANTS,
};
pub use head::{
    ApplyOutcome, BlockAdded, CasHead, CasMutableStore, Dependency, EpochFloor, FactSet,
    HeadStatus, InvalidReason, ListAdded, ReadStatus, Snapshot, SyncReport, WriterRemoval,
    DEFAULT_WAITING_BYTES, DEFAULT_WAITING_CAPACITY, FORK_LIMIT, MAX_AGE_AWAY_SECS,
    MAX_AGE_HOME_SECS, MAX_PERSISTED_BLOCK_BYTES, MAX_PERSISTED_RECORDS,
    MAX_PERSISTED_STEWARD_FACTS, MAX_UNCHECKED_LISTS, MAX_UNCHECKED_PER_BODY,
    MAX_UNCHECKED_PER_SERIAL,
};
pub use keys::{
    derive_epoch_key_for_tag, derive_partition_tag, derive_realm_wrap_key, random_bytes32,
    DeviceRoot, KDek, KEpoch, KRealm, PartitionTag, RealmWrapKey, PARTITION_TAG_LEN,
};
pub use mutable::{CasUpdate, CAS_RECORD_MAX_LEN, CAS_RECORD_MIN_LEN, KEY_ID_LEN, MAX_PARENTS};
pub use outbox::{
    Draft, Durable, FileDurable, MemoryDurable, Outbox, SignedWrite, MAX_COUNTERS, MAX_DRAFTS,
    MAX_DRAFT_BYTES, MAX_DRAFT_VALUE, MAX_RESTORES, MAX_UNPUBLISHED, MAX_UNPUBLISHED_BYTES,
};
pub use partition::{
    export_partition_bundle, import_partition_bundle, rekey_block, BundleKey, ImportedPartition,
    PartitionBundle, PartitionKind, PartitionState, RotationGrants, MAX_ANSWERED_NONCES,
    MAX_LEDGER_DEVICES, POST_COMPROMISE_GENERATION_FLOOR,
};
pub use recovery::{
    InMemoryEscrow, KeyPurpose, RecoveryCard, RecoveryEscrowProvider, WrappedRecovery, QR_PREFIX,
    STANDALONE_QR_PREFIX, WRAPPED_VERSION,
};
pub use restore::{
    OpenedRestore, RestoreGrant, RestoreNonce, RestoreRequest, MAX_RESTORE_REQUESTS,
    RESTORE_NONCE_LEN,
};
pub use seal::{DeviceSealKey, DeviceSealPublic};
pub use secrets::{
    Freshness, IndexReport, Secret, SecretId, SecretStore, UploadReport, MAX_SECRET_NAME_LEN,
};
pub use writer::{derive_writer_key, WriterKey, WriterKeyRegistration, WRITER_REGISTRATION_LEN};
pub use writer_list::{
    ListStanding, WriterList, MAX_LIST_WRITERS, WRITER_LIST_MAX_LEN, WRITER_LIST_MIN_LEN,
};
