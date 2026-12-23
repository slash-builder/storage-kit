//! Error type for the D-1 layer. Separate from [`crate::StorageError`] so the frozen engine error enum is unchanged.

use thiserror::Error;

pub type D1Result<T> = std::result::Result<T, D1Error>;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum D1Error {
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
    #[error("too many quarantined conflicts for this key")]
    TooManyConflicts,
    #[error("invalid partition: {0}")]
    InvalidPartition(String),
    #[error("invalid key: {0}")]
    InvalidKey(String),
    #[error("input too large: {0}")]
    TooLarge(String),
    #[error("too many devices (max {0})")]
    TooManyDevices(usize),
    /// A batch offered to `DeviceKeyring::accept_all` held more grants than a device will look at; none was tried.
    #[error("too many candidate grants in one batch (max {0})")]
    TooManyCandidateGrants(usize),
    #[error("malformed block: {0}")]
    MalformedBlock(String),
    /// A CAS record whose bytes or fields break the parse rules (see [`super::mutable`]).
    #[error("malformed CAS record: {0}")]
    MalformedRecord(String),
    /// A writer list that is not well formed, or is for another realm or partition (see [`super::writer_list`]).
    #[error("invalid writer list: {0}")]
    InvalidWriterList(String),
    /// Wrong key, wrong epoch, or any tampering with header, AAD, wrapped key or ciphertext.
    #[error("AEAD authentication failed")]
    AeadAuthFailed,
    /// No key for this device, partition or epoch (for example a device that was revoked before the epoch began, or was
    /// never granted it).
    #[error("key missing for {0}")]
    KeyMissing(String),
    /// An epoch grant that is malformed, addressed to another device, or whose sealed key did not open.
    #[error("invalid epoch grant: {0}")]
    InvalidGrant(String),
    #[error("bad signature")]
    BadSignature,
    /// A signature names a steward certificate serial that is not held.
    #[error("steward certificate {0} is not held")]
    UnknownCertificate(u32),
    /// A signature names a steward certificate serial the realm root has revoked.
    #[error("steward certificate {0} is revoked")]
    RevokedCertificate(u32),
    /// A signature names a serial for which two different valid certificates are held, so neither counts.
    #[error("steward certificate serial {0} is faulted")]
    FaultedCertificate(u32),
    /// An enrolment attestation answered a challenge that is not the one outstanding for the device (a newer one replaced
    /// it, or it was already used).
    #[error("enrolment challenge is not the outstanding one for the device, or was already used")]
    StaleEnrolmentChallenge,
    /// Persisted device secrets in a version this code does not read.
    #[error("device secrets are version {0}, which is not known")]
    UnknownDeviceSecretsVersion(u8),
    /// `enroll` for a device id that is already enrolled.
    #[error("device `{0}` is already enrolled")]
    AlreadyEnrolled(String),
    /// A seal key the partition already enrolled and stopped enrolling (the device re-enrolled or was revoked), or that a
    /// re-enrolment did not change.
    #[error("seal key was already used and is retired")]
    SealKeyRetired,
    /// A seal key that is already enrolled under another device id.
    #[error("seal key is already enrolled under another device")]
    SealKeyInUse,
    #[error("partition {0} cannot be exported or detached")]
    NotDetachable(String),
    #[error("bad recovery code: {0}")]
    BadRecoveryCode(String),
    /// A wrapped recovery key was made for a different purpose than the caller asked for (e.g. stewardship vs realm).
    #[error("recovery key purpose mismatch: expected {expected}, found {found}")]
    PurposeMismatch { expected: String, found: String },
    /// `epoch_id` is at `u64::MAX`; rotating again would wrap.
    #[error("epoch counter overflow")]
    EpochOverflow,
    /// A new write sealed below the partition's minimum write epoch (revocation floor).
    #[error("block epoch {epoch} is below the minimum write epoch {minimum}")]
    EpochBelowMinimum { epoch: u64, minimum: u64 },
    /// A write by a key that is not listed as a writer here (not on the list for the floor, or removed).
    #[error("this writer key is not an eligible writer of the partition")]
    NotAWriter,
    /// A write by a writer that is over the fork limit on this key.
    #[error("this writer is banned on this key")]
    WriterBanned,
    /// `resolve_conflict` named a record that is not a conflict of the key.
    #[error("not a conflict of this key")]
    ConflictNotFound,
    /// `rev` or `wseq` is at `u64::MAX`; one more would wrap.
    #[error("revision counter overflow")]
    RevOverflow,
    /// The newest ledger floor the device holds is older than the window or ahead of the replica: reads and writes fail
    /// closed. Reconnect to refresh it.
    #[error("the epoch floor is stale: reconnect to refresh it")]
    StaleFloor,
    /// A restore request or grant that is malformed, or a grant that does not clear this device's outstanding restore.
    #[error("invalid restore: {0}")]
    InvalidRestore(String),
    /// This device was restored and has not yet been given a new writer generation for the partition: it does not write.
    #[error("this partition's writer key must be renewed first: a restore is outstanding")]
    RestorePending,
    /// The steward has already answered a restore request with this nonce (or answered too many for the device).
    #[error("restore request refused: {0}")]
    RestoreRefused(String),
    /// The device's durable state could not be written or read.
    #[error("durable state: {0}")]
    Durable(String),
    /// There is no outbox state for a unit that is not new: its counter is lost, and an empty one would start it again at
    /// zero. Recover it (a restore is required before it signs) rather than open it empty.
    #[error("the outbox state is missing for a unit that is not new: recover it, which requires a restore")]
    OutboxMissing,
    /// The unit's secrets record no writer generation for the partition, so the outbox does not sign in it: see
    /// [`DeviceSecrets::record_gen_persisted`](super::device::DeviceSecrets::record_gen_persisted).
    #[error("the unit's secrets record no writer generation for this partition")]
    NoWriterGeneration,
    /// The steward state issues no restore grant and no generation: it is a successor that has loaded no restore ledger and
    /// has not been told, after a compromise, that the ledger is lost (see `PartitionState::successor`).
    #[error("the steward state is not initialised: load the restore ledger, or lift the refusal after a compromise")]
    StewardNotInitialised,
    /// The restore ledger this steward state holds is behind what was published for it.
    #[error("the restore ledger is behind what was published: it is at answer {loaded}, {published} was published")]
    LedgerBehind { loaded: u64, published: u64 },
    /// An outbox state exists where a new one was to be made.
    #[error("an outbox state exists already")]
    OutboxExists,
    /// The outbox's durable state is damaged or not a state this code reads.
    #[error("invalid outbox state: {0}")]
    InvalidOutbox(String),
    /// The device has signed records on this key that its local store does not hold (it holds this writer's records only up
    /// to `held`, and the device has signed up to `signed`): take its own records back in before writing.
    #[error("this device signed up to wseq {signed} on this key and the store holds its records only up to {held}")]
    WriterBehind { held: u64, signed: u64 },
    /// A secret's name is empty or too long.
    #[error("invalid secret name: {0}")]
    InvalidSecretName(String),
    /// The plaintext of a secret's block is not a well-formed secret (version, name, value).
    #[error("malformed secret: {0}")]
    MalformedSecret(String),
    /// No secret with this id has a head.
    #[error("secret not found: {0}")]
    SecretNotFound(String),
    #[error("randomness unavailable: {0}")]
    Rng(String),
}
