//! # Storage Kit — bitchain's content-addressed storage engine (format v3)
//!
//! Content-addressed binary storage: BLAKE3 `(partition_id, content_id)`
//! addressing, recursive fragmentation (fixed 1024-child fanout),
//! Zstd-compressed packfiles, per-partition dedup, plus the async transport
//! `backend` layer (local/S3/HTTP). Locked by design decision;
//! relocated here from `slash-builder/bitchain` 2026-08-23 per
//! a follow-up design decision that this was a *location* defect, not a
//! *shape* defect.
//!
//! Layering:
//! - [`addressing`] — `Hash`, `PartitionId`
//! - [`fragment`] — chunking + the leaf/list-node recursive tree
//! - [`store`] — the [`store::ImmutableStore`]/[`store::MutableStore`]
//!   traits and the reference local-filesystem packfile implementation
//!   ([`store::PartitionStore`])
//! - [`backend`] — async transport wrappers (`LocalBackend`, `S3Backend`,
//!   `HttpBackend`) over the same content-addressed contract, for host
//!   applications that need non-blocking I/O
//!
//! `bitchain` (`slash-builder/bitchain`) is this crate's first consumer: it
//! depends on `storage-kit` for the engine and keeps only the CLI command
//! surface, the manifest protocol format, and GC. **This crate does not
//! depend on `bitchain`** — the dependency direction inverted with this
//! relocation; `Manifest`/`ManifestEntry` (the v2 manifest schema) stay in
//! `bitchain`, not here.
//!
//! **v1 is not read by this crate.** Format v3 is the primary surface; a
//! `--legacy` v1 read path is a bitchain-CLI-level decision, not this
//! crate's concern.
//!
//! ## The namespace layer (`ns` feature, additive)
//!
//! [`ns`] is a second, independent layer: one path-addressed file tree over mounted backends (an OS directory confined
//! with `cap-std`, an in-memory tree), with versions, atomic replace and a polling watcher. It shares no types or
//! dependencies with the content-addressed engine below and is not part of the frozen surface described next.
//!
//! ## Frozen public surface (interface lock, 2026-08-26)
//!
//! **The root re-export block below *is* the frozen surface.** Names, signatures,
//! field shapes, trait method sets, and enum variants are all locked;
//! breaking any of them requires a design decision, not a patch, and
//! (this crate is pre-1.0) bumps the **minor** version (the commit title says so, and release-plz carries it into `CHANGELOG.md`).
//!
//! Three rules make "frozen" mean one unambiguous thing:
//!
//! 1. **The root re-exports are complete.** A consumer must never have to
//!    reach through a module path to use the locked engine. If it is part
//!    of the contract it is re-exported here; the `tests/conformance.rs`
//!    suite is required to compile against the root re-exports alone. If
//!    a case cannot be written that way, this block is what gets fixed.
//!    As of 2026-09-22 (A4, standalone-first partitions), [`HttpBackend`]
//!    and [`S3Backend`] are re-exported behind the `http`/`s3` Cargo
//!    features respectively — still frozen names/shapes when the feature
//!    is enabled, just not unconditionally compiled. The same holds for
//!    the [`ns`] module (feature `ns`): additive, and outside the frozen
//!    engine surface described here. `default = ["engine", "s3", "http", "ns"]`
//!    means every consumer that hasn't opted out with
//!    `default-features = false` sees the engine unchanged (and gains
//!    the `ns` module and its three small direct dependencies).
//! 2. **Being re-exported here is necessary but not sufficient.** Nothing is
//!    held out of the freeze silently; an exception would be named here.
//! 3. **Not everything public is frozen.** [`store::packfile`] is public
//!    because the on-disk format is inspectable, but only its *format*
//!    constants ([`store::packfile::PACK_MAGIC`],
//!    [`store::packfile::IDX_MAGIC`], [`store::packfile::FORMAT_VERSION`],
//!    and the `*_LEN` layout constants) carry the freeze — those are wire
//!    format and change only with [`FORMAT_VERSION`]. Its writer/reader
//!    API (`PackWriter`, `encode`/`decode`, `read_index`, …) is
//!    **implementation, explicitly outside the lock**, and may change in a
//!    minor release. Bind to [`ImmutableStore`] instead.
//!
//! ### Addressing carries no context
//!
//! `storage_kit` addresses by `(partition_id, content_id)` and knows
//! nothing of logical identity. The engine holds the hash and deduplicates
//! on it alone — identical bytes are one physical entry — and the context
//! of a reference is held by the product's manifest, beside the path.
//! A context field in the pack entry would make identical bytes store
//! twice, and would place an open-vocabulary opaque identifier in a
//! cleartext replicated header, so there is none. `tree.root` is a bare
//! [`struct@Hash`], and internal fragmentation nodes are keyed on hash
//! alone.
//!
//! `tests/conformance.rs` asserts the property directly with three cases:
//! same-bytes-one-partition dedup to exactly one physical entry, no
//! unauthenticated caller-supplied value in any cleartext header, and no
//! free-form logical-identity constructor on the public surface other than
//! [`PartitionId`], whose use is gated by [`PartitionStore::create`]'s
//! derivation check against the closed `subject.kind` vocabulary.
//!
//! **This crate deliberately owns no manifest type.** The v2
//! `Manifest`/`ManifestEntry` schema lives in `bitchain`, and
//! `bitchain-volume`'s `bcv-cas` keeps its own distinct flat manifest
//! shape over the same engine (dependency inversion, re-affirmed 2026-08-26).
//! Two products, two manifest formats, one storage engine — that is the
//! intended factoring, and it is why a kit-owned `Manifest` would be
//! wrong. Both manifest formats are wire formats and are governed by their
//! own products under spec-kit discipline, not here.
//!
//! ## R3 partitions — person, household, and service (additive, 2026-09-22)
//!
//! [`PartitionId::for_person`], [`PartitionId::for_household`], and
//! [`PartitionId::for_service`] are additive convenience constructors
//! one partition per person, household and service principal, with the `service:`
//! extension (the format-reservations spec §R.5): **one
//! partition per person, one per household, and one per headless service
//! principal**, derived as `PartitionId::derive(&format!
//! ("person:{account_id}"))` / `PartitionId::derive(&format!
//! ("household:{hid}"))` / `PartitionId::derive(&format!
//! ("service:{service_id}"))` respectively. The `person:`/`household:`/
//! `service:` string prefix is the domain separator — it guarantees these
//! three partitions can never collide even if the raw ids happen to share a
//! value, and it matches the canonical-construction convention
//! [`PartitionId::derive`] already documents. `service` exists because a
//! headless principal needs a partition whose key is not a second wrap of a
//! person's — a division CI job cannot run under a person's principal.
//! Existing `PartitionId` derivation, encoding, and on-disk format are
//! unchanged; these are additive helpers over the same constructor, not a
//! new type or a new addressing scheme.
//!
//! **No-cross-partition-dedup rule (R3, binding):** this crate's dedup is
//! and stays scoped to a single partition ([`store::ImmutableStore::put`]
//! dedups only within the partition it was opened on; no pack ever spans
//! partitions — see [`store`]). Content shared into a household is a
//! **copy** written into the household partition, not a cross-partition
//! reference — callers wrap that copy under a per-member household key
//! above this crate, since this crate has no key-wrapping concept. This
//! crate provides no cross-partition dedup primitive and none should be
//! added without a format-version bump.
//!
//! ## Partition provisioning and the metadata record (2026-09-23)
//!
//! [`PartitionStore::open`] **no longer creates a partition on first
//! use.** [`PartitionStore::create`]/[`PartitionStore::open`] split
//! mkdir-on-first-write into an explicit provisioning step
//! ([`error::StorageError::PartitionNotProvisioned`] /
//! [`error::StorageError::PartitionAlreadyProvisioned`]), per
//! the format-reservations spec §3.7 — a behavioural
//! break in a frozen name that the spec states is itself the
//! design decision authorizing it, scoped to exactly this change.
//! [`list_partitions`] reports only provisioned partitions.
//!
//! Every partition now carries a portable [`partition::PartitionRecord`]
//! (`partition.json`, replicated with the data — its `retention_class`
//! and key-epoch state are properties of the bytes) and, at the store
//! root outside every partition directory, a local
//! [`partition::LocalBinding`] (`partitions.local.json`, never
//! replicated). See [`partition`] for the full schema and for the
//! structural mechanism — not a code-review convention — that guarantees
//! retention reaches a person partition identically to a household
//! partition.
//!
//! This work's own `partition.json` schema is unaffected by the pack/idx
//! entry layout — `format_version` here follows
//! [`FORMAT_VERSION`] and nothing else about this record's shape changes.
//!
//! ## Cargo features
//!
//! * **`engine`** (default): the content-addressing storage engine. With `default-features = false` the crate is the `d1`
//!   module (sealing, grants, the outbox, signed records, the secret store) and `FORMAT_VERSION` and `VERSION`, and none of
//!   the engine's dependencies (no `zstd`, `zstd-sys`, `fastcdc`, `memmap2`, `tokio`, `serde`, `serde_json`, `time`,
//!   `async-trait`). The feature switches on the modules `addressing`, `backend`, `error`, `fragment`, `partition` and
//!   `store`, and the root items that name them: `Hash`, `PartitionId`, `AsyncImmutableStore`, `LocalBackend`, `Result`,
//!   `StorageError`, `build_fragment_tree`, `read_fragment_tree`, `walk_hashes`, `ChunkingProfile`, `FragmentTree`,
//!   `RootType`, `copy_partition_record`, `EncryptionMode`, `LocalBinding`, `PartitionKey`, `PartitionRecord`,
//!   `PartitionSpec`, `ReplicationTarget`, `RetentionClass`, `Subject`, `SubjectKind`, `packfile`, `list_partitions`,
//!   `ImmutableStore`, `MutableStore` and `PartitionStore`.
//! * **`s3`**, **`http`** (default): the network backends of the engine; each implies `engine`.
//! * **`ns`** (default): the namespace layer, independent of the engine. **`conformance`** (implies `ns`): its conformance
//!   suite.
//! * **`test-support`**: constructors for tests only (see [`d1`]); never a default.

#[cfg(feature = "engine")]
pub mod addressing;
#[cfg(feature = "engine")]
pub mod backend;
#[cfg(feature = "engine")]
pub mod error;
#[cfg(feature = "engine")]
pub mod fragment;
#[cfg(feature = "engine")]
pub mod partition;
#[cfg(feature = "engine")]
pub mod store;

// The namespace layer (docs are on the module itself). Unsafe code is forbidden in this module and everything under it.
#[cfg(feature = "ns")]
#[forbid(unsafe_code)]
pub mod ns;

// D-1 encrypted blocks, partition hierarchy, signed CAS heads, per-secret store and Recovery Card. Additive:
// not part of the frozen root surface above, and reached only through `storage_kit::d1::...`. Unsafe code is forbidden.
#[forbid(unsafe_code)]
pub mod d1;

#[cfg(feature = "engine")]
pub use addressing::{Hash, PartitionId};
#[cfg(feature = "http")]
pub use backend::HttpBackend;
#[cfg(feature = "s3")]
pub use backend::S3Backend;
#[cfg(feature = "engine")]
pub use backend::{AsyncImmutableStore, LocalBackend};
#[cfg(feature = "engine")]
pub use error::{Result, StorageError};
#[cfg(feature = "engine")]
pub use fragment::{
    build_fragment_tree, read_fragment_tree, walk_hashes, ChunkingProfile, FragmentTree, RootType,
};
#[cfg(feature = "engine")]
pub use partition::{
    copy_partition_record, EncryptionMode, LocalBinding, PartitionKey, PartitionRecord,
    PartitionSpec, ReplicationTarget, RetentionClass, Subject, SubjectKind,
};
#[cfg(feature = "engine")]
/// Re-exported so external inspectors (e.g. `tests/conformance.rs`, held to
/// the root-re-exports-only rule above) can reach the on-disk format
/// constants and the raw reader/writer without a `storage_kit::store::…`
/// module path. Only the `*_LEN`/`*_MAGIC`/`FORMAT_VERSION` constants carry
/// the freeze; see [`store::packfile`]'s module docs.
pub use store::packfile;
#[cfg(feature = "engine")]
pub use store::{list_partitions, ImmutableStore, MutableStore, PartitionStore};

/// Without the `engine` feature the storage engine is not part of the crate: its items are not there.
///
/// ```compile_fail,E0432
/// use storage_kit::PartitionStore;
/// ```
///
/// ```compile_fail,E0432
/// use storage_kit::{Hash, PartitionId, StorageError};
/// ```
///
/// ```compile_fail,E0433
/// let _ = storage_kit::store::packfile::FORMAT_VERSION;
/// ```
#[cfg(not(feature = "engine"))]
const _WITHOUT_THE_ENGINE: () = ();

/// On-disk storage format version this crate implements. This is **not** the
/// crate's SemVer version (see `Cargo.toml` and the table in `README.md`); the
/// two are independent. See `manifest::FORMAT_VERSION`
/// (in `bitchain`) and `store::packfile::FORMAT_VERSION` for the same
/// constant scoped to each wire artifact — all are required to stay in
/// lockstep.
pub const FORMAT_VERSION: u32 = 3;

/// Crate version, sourced from `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_version_is_three() {
        assert_eq!(FORMAT_VERSION, 3);
    }

    #[test]
    fn version_is_set() {
        assert!(!VERSION.is_empty());
    }
}
