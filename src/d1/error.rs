//! Error type for the D-1 layer. Separate from [`crate::StorageError`] so the frozen engine error enum is unchanged.

use thiserror::Error;

pub type D1Result<T> = std::result::Result<T, D1Error>;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum D1Error {
    #[error("invalid partition: {0}")]
    InvalidPartition(String),
    #[error("invalid key: {0}")]
    InvalidKey(String),
    #[error("input too large: {0}")]
    TooLarge(String),
    #[error("too many devices (max {0})")]
    TooManyDevices(usize),
    #[error("malformed block: {0}")]
    MalformedBlock(String),
    /// Wrong key, wrong epoch, or any tampering with header, AAD, wrapped key or ciphertext.
    #[error("AEAD authentication failed")]
    AeadAuthFailed,
    /// The block carries no wrapped key for this device (e.g. it was revoked before the block was written).
    #[error("key missing for device {0}")]
    KeyMissing(String),
    #[error("bad signature")]
    BadSignature,
    #[error("revision 0 is not valid")]
    ZeroRev,
    #[error("invalid prev_hash for revision {0}")]
    InvalidPrev(u64),
    #[error("stale revision {rev} (current is {current})")]
    StaleRev { rev: u64, current: u64 },
    #[error("revision gap: got {rev}, expected {expected}")]
    RevGap { rev: u64, expected: u64 },
    #[error("writer {0} is not authorized")]
    UnauthorizedWriter(String),
    #[error("conflict not found")]
    ConflictNotFound,
    #[error("too many quarantined conflicts for this key")]
    TooManyConflicts,
    #[error("partition {0} cannot be exported or detached")]
    NotDetachable(String),
    #[error("secret not found: {0}")]
    SecretNotFound(String),
    #[error("bad recovery code: {0}")]
    BadRecoveryCode(String),
    /// A wrapped recovery key was made for a different purpose than the caller asked for (e.g. stewardship vs realm).
    #[error("recovery key purpose mismatch: expected {expected}, found {found}")]
    PurposeMismatch { expected: String, found: String },
    /// `epoch_id` is at `u64::MAX`; rotating again would wrap.
    #[error("epoch counter overflow")]
    EpochOverflow,
    /// `rev` is at `u64::MAX`; advancing again would wrap.
    #[error("revision counter overflow")]
    RevOverflow,
    /// A new write sealed below the partition's minimum write epoch (revocation floor).
    #[error("block epoch {epoch} is below the minimum write epoch {minimum}")]
    EpochBelowMinimum { epoch: u64, minimum: u64 },
    #[error("randomness unavailable: {0}")]
    Rng(String),
}
