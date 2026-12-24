# Changelog

All notable changes to **storage-kit** (published as `slashbuilder-storage-kit`) will be documented in this file.

The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0](https://github.com/slash-builder/storage-kit/compare/v0.3.1...v0.4.0) - 2026-12-24

Breaking in two places: for `default-features = false` users of the engine, and for users of `S3Backend` who relied on the
HTTP client the SDK ships. `S3Backend`'s API is unchanged, and a client built from `aws-config` behaves as before; a client
built directly with `aws_sdk_s3::Config::builder()` and no `http_client(...)` now fails every request at runtime (see below).

### Changed (breaking)

- The storage engine is the new cargo feature **`engine`**, on by default. With `default-features = false` the crate is now
  the `d1` module plus `FORMAT_VERSION` and `VERSION`, and these are **no longer there**: the modules `addressing`,
  `backend`, `error`, `fragment`, `partition` and `store`, and the root items `Hash`, `PartitionId`, `AsyncImmutableStore`,
  `LocalBackend`, `Result`, `StorageError`, `build_fragment_tree`, `read_fragment_tree`, `walk_hashes`, `ChunkingProfile`,
  `FragmentTree`, `RootType`, `copy_partition_record`, `EncryptionMode`, `LocalBinding`, `PartitionKey`, `PartitionRecord`,
  `PartitionSpec`, `ReplicationTarget`, `RetentionClass`, `Subject`, `SubjectKind`, `packfile`, `list_partitions`,
  `ImmutableStore`, `MutableStore` and `PartitionStore`. The features `s3` and `http` now imply `engine`.
- To keep the 0.3 behaviour with `default-features = false`, add the feature:
  `slashbuilder-storage-kit = { version = "0.4", default-features = false, features = ["engine"] }`.
- The `s3` feature no longer enables an HTTP client for the AWS SDK, and no longer depends on `aws-config`. `S3Backend::new`
  takes an `aws_sdk_s3::Client` that the caller builds, so the crate needs the SDK's types and nothing that makes a
  connection: the SDK's default client is built on `aws-lc` (`aws-lc-sys`, which needs cmake, C and assembly) and, on macOS, on
  `security-framework`, and neither is in the closure now. The caller's client carries its own HTTP client and TLS stack
  (`aws_sdk_s3::Config::builder().http_client(...)`). To get the 0.3 client back, depend on `aws-config` and `aws-sdk-s3`
  yourself with their default features (the same SDK client) and pass its `Client` to `S3Backend::new`. A consumer that
  built its client from `aws-config` needs no change but to list `aws-config` itself, which it had to do to call it.
  A client built with no HTTP client now fails each request with the SDK's "no HTTP client" error, which `S3Backend` returns as
  `StorageError::Backend`.

### Added

- A consumer of `d1` alone (`default-features = false`) no longer builds `zstd`, `zstd-sys` (a native crate), `fastcdc`,
  `memmap2`, `tokio`, `async-trait`, `serde`, `serde_json` or `time`: 50 crates in the dependency closure instead of 74.
- The dependency closure with every feature on, on every target, has no `aws-lc-sys`, `aws-lc-rs`, `security-framework`,
  `security-framework-sys`, `rustls-native-certs` or `aws-config`. `http` is on `rustls` with `ring`, as before. The crates
  with native code that remain are `blake3` and `ring` always, `zstd-sys` under `engine` (the Zstd packfile format), and
  `linux-raw-sys` on Linux.

## [0.3.1](https://github.com/slash-builder/storage-kit/compare/v0.3.0...v0.3.1) - 2026-12-23

Additive: no existing item changes.

### Added

- *(d1)* `SecretStore::for_tag` and `SecretStore::with_cas_for_tag` build a secret store from a partition's tag, for a
  device, which does not hold the steward's `PartitionState`. The store has the gates of one made with
  `SecretStore::new`.
- *(d1)* `CasMutableStore::load_persisted_facts` reloads a replica from the `FactSet` it persisted
  (`persisted_facts`), checking every fact as live ingestion does and refusing a set over `MAX_PERSISTED_RECORDS`,
  `MAX_PERSISTED_BLOCK_BYTES` or `MAX_PERSISTED_STEWARD_FACTS`.
- *(d1)* `storage_kit::d1::ed25519` re-exports `SigningKey`, `VerifyingKey`, `Signature`, `Signer` and `Verifier`.

## [0.3.0](https://github.com/slash-builder/storage-kit/compare/v0.2.1...v0.3.0) - 2026-12-23

Breaking (pre-1.0 minor), in the `d1` module and in the handling of sealed partitions. The design is in
`docs/d1-key-distribution.md`.

### Added

- *(d1)* Epoch-key distribution. A device holds the epoch keys it was granted and never `K_realm`. The steward grants
  each device a `K_epoch` as an HPKE-sealed, steward-signed `EpochGrant` (`DeviceSealKey`, `DeviceSealPublic`,
  `DeviceKeyring`, `RotationGrants`); rotation and revocation grant the new epoch to the remaining devices. Dependency:
  `hpke` 0.15.3.
- *(d1)* Steward certificates (`RealmRoot`, `StewardCert`, `StewardCertRevocation`, `CertStore`, `SharedCertStore`): a
  device pins the realm root's key; the steward's signing key is certified by it, with revocation and no clock.
- *(d1)* Block format version 4 (`D1Block`): a partition is named by an opaque 16-byte `PartitionTag`, padded with Padme,
  one key wrap, no device ids.
- *(d1)* Signed records, writer lists and the head rule (`CasUpdate`, `WriterList`, `CasMutableStore`): per-partition
  writer keys, admission by the writer list of the record's own epoch, an epoch floor, forks bounded per writer, a head
  and conflicts that depend only on the facts held, and a reading-side freshness check.
- *(d1)* `Outbox`: a durable write counter with the signed, unpublished writes, so that a `wseq` is signed once. A device
  restored from a backup asks the steward for a new writer generation (`RestoreRequest`, `RestoreGrant`, a signed restore
  ledger, `PartitionState::successor`) and signs nothing until it has one. `DeviceSecrets::record_gen_persisted` records a
  generation and stores the secrets before they change.
- *(d1)* `SecretStore` (one block per secret, the name inside the sealed value) and the Recovery Card.
- *(d1)* `PartitionState::successor` makes the state of a steward that replaces another: it issues nothing until it has
  loaded the previous restore ledger or been told, after a compromise, that the ledger is lost
  (`lift_after_compromise`, which starts every device at `POST_COMPROMISE_GENERATION_FLOOR`).
- *(storage)* `PartitionStore::create_sealed`, `PartitionId::from_tag`, `PartitionStore::bind_sealed_tag`,
  `PartitionStore::write_sealed_manifest` and `ReplicationTarget`.
- *(test-support)* A `test-support` feature (not a default feature, not stable API) exposes the record, grant and ledger
  signers that bypass the outbox and the steward's checks. It belongs under `[dev-dependencies]` only.
- Tests: a randomised decoder test (`tests/d1_decoder_fuzz.rs`) and head-rule vectors under `tests/vectors`.

### Changed (breaking)

- *(d1)* `D1Block::seal` and `open` take a `KEpoch`. Removed `DeviceWrapSecret`, `DeviceWrapKey`,
  `derive_device_wrap_key`, `WrappedDeviceKey` and `D1Block::open_with_epoch_key`. Only block version 4 is read.
- *(d1)* `PartitionState::{enroll, revoke_device, seal}`, `rekey_block`, `ImportedPartition::open` and
  `SecretStore::{get, put, revoke_device}` take or return the new types. Writes are signed through the outbox.
- *(storage)* A person or stewardship partition must be sealed. `PartitionStore::create` refuses a sealed spec (use
  `create_sealed`) and a plaintext person subject (`StorageError::PlaintextRefused`), and an empty subject id
  (`StorageError::InvalidAddress`), as it does an id of only white space or with a control or format character. `S3Backend::new` and `HttpBackend::new` take a `ReplicationTarget`.
  `list_manifests` on a sealed partition is an error, and `presigned_put_url` is refused for one.
- *(deps)* `curve25519-dalek >= 5.1.0` is a direct requirement (RUSTSEC-2026-0620).

## [0.2.1](https://github.com/slash-builder/storage-kit/compare/v0.2.0...v0.2.1) - 2026-11-26

### Added

- *(ns)* add the namespace layer, one file tree over mounted backends ([#17](https://github.com/slash-builder/storage-kit/pull/17))

### Fixed

- *(ns)* correct HostDir hard-link, FIFO and version docs; fix a Windows test flake ([#18](https://github.com/slash-builder/storage-kit/pull/18))
- *(deps)* update url to 2.5.9 (RUSTSEC-2026-0592) ([#10](https://github.com/slash-builder/storage-kit/pull/10))

### Other

- date the 0.2.0 changelog heading ([#8](https://github.com/slash-builder/storage-kit/pull/8))
- *(deps)* Bump zstd from 0.13.5 to 0.14.4 ([#4](https://github.com/slash-builder/storage-kit/pull/4))

## [0.2.0] - 2026-11-17

This is the first version published on crates.io, under the package name
**`slashbuilder-storage-kit`**. The library name is unchanged: you still write
`use storage_kit::...`.

This Kit is **pre-1.0** and its version numbers say so. `0.2.0` is the
format-v3 engine plus everything additive since the format-v2 engine (`0.1.x`).
Pre-1.0, a breaking change bumps the **minor** version; 1.0 comes only when the
API and its conformance tests are frozen and the maintainer rules it.
`FORMAT_VERSION` (the on-disk layout) is a **separate number** from the crate
version and is never used to pick one. The key-and-encryption seam (format v4)
would be `0.3.0`.

Minimum supported Rust version: **1.88**, set by the AWS SDK dependencies of the
default `s3` feature and verified with `cargo check --all-features --locked`.

### Changed (breaking relative to 0.1.x) — format v3

- **`Context` and `Address` retired.** The address of record is
  `(partition_id, content_id)`; logical identity lives in the reference layer
  of the product above this crate (`bitchain`'s manifest, for one), not the
  engine. Pack/idx layout bumped to `FORMAT_VERSION = 3`.
- **`PartitionStore::create` / `open` split.** `open` no longer creates a
  partition on first use; an unprovisioned partition returns an error. Callers
  must provision explicitly.
- **Partition metadata record** (`partition.json`), including
  `encryption_mode`, and **`PartitionId::for_service`**.
- A conformance case replaced the old tripwire: no free-form logical-identity
  constructor may exist on the public surface other than `PartitionId::derive`,
  which is gated by `PartitionStore::create`'s derivation check.

- **`aws-sdk-s3` is now depended on with `default-features = false`**
  (`default-https-client`, `rt-tokio`, `http-1x` enabled). This drops two of its
  default features: the legacy hyper 0.14 / rustls 0.21 connector, which carries
  open RustSec advisories and is not the connector `aws-config` selects, and
  `sigv4a` (multi-region access point signing, not used by this crate). The
  HTTPS client is the rustls 0.23 one `aws-config` already used. A consumer that
  relied on either dropped feature through this crate's `s3` feature must
  enable it on its own `aws-sdk-s3` dependency.

### Added

- **`s3` and `http` Cargo features**, gating `aws-sdk-s3`/`aws-config` and
  `reqwest` respectively (plus `bytes`, which only `S3Backend` uses).
  `default = ["s3", "http"]`, so existing consumers are unaffected; a
  local-only consumer can set `default-features = false` to link neither cloud
  transport. `cargo tree --no-default-features` shows no `aws-*`, `reqwest` or
  `hyper` crates. The root re-exports of `HttpBackend` and `S3Backend` are
  behind their respective features, with the same names and shapes when the
  feature is enabled.
- **`PartitionId::for_person` / `PartitionId::for_household`**: domain-separated
  convenience constructors (`person:{account_id}`, `household:{hid}`) over
  `PartitionId::derive`. They do not change existing `PartitionId` derivation,
  encoding or the on-disk format. The no-cross-partition-dedup rule (shared
  content is a copy into the household partition, wrapped per member above this
  crate) is documented at the crate root.

### Frozen — interface lock, 2026-08-26

The **public surface is locked**: the crate-root re-export block in
`src/lib.rs` is the frozen surface, frozen as a whole (names, signatures, field
shapes, trait method sets and enum variants), together with at least one
CI-enforced conformance test.

- `addressing::{Hash, PartitionId}`, plus the `HASH_LEN` / `PARTITION_ID_LEN`
  layout constants.
- `fragment::{ChunkingProfile, FragmentTree, RootType}` and the verbs
  `build_fragment_tree`, `read_fragment_tree`, `walk_hashes`.
- `store::{ImmutableStore, MutableStore, PartitionStore}` and
  `list_partitions`. The four-method `ImmutableStore`
  (`get`/`has`/`put`/`partition_id`) is frozen so other crates can compose it
  rather than fork it.
- `backend::{AsyncImmutableStore, LocalBackend, S3Backend, HttpBackend}`.
- `error::{Result, StorageError}` and the `FORMAT_VERSION` constant.

**Behaviour frozen alongside the shape:** identical bytes address identically
within a partition (`put` dedups, and its returned address agrees with
`Hash::of`); `get` verifies the BLAKE3 digest on every read and fails rather
than return corrupt bytes; `build_fragment_tree` / `read_fragment_tree`
round-trip exactly; and every hash `walk_hashes` reaches is resident in the
store.

**Not frozen, explicitly:** `store::packfile`'s writer/reader API (`PackWriter`,
`Codec`, `EntryMeta`, `SealedLocation`, `encode`/`decode`, `get_at`,
`read_index`/`write_index`, `rebuild_index_entries`, `verify_trailer`). The
module stays public so the on-disk format is inspectable, and its *format*
constants (`PACK_MAGIC`, `IDX_MAGIC`, `FORMAT_VERSION`, and the `*_LEN` layout
constants) carry the freeze as wire format, but the API around them is
implementation and may change in a minor release. Compose `ImmutableStore`
instead.

**Lock gate:** `tests/conformance.rs` is an integration test, so it links
`storage-kit` as an external crate, and it imports the frozen
`spec_kit::conformance::{Case, run_suite}` harness from
`slashbuilder-spec-kit`. Its imports are deliberately flat
(`use storage_kit::{…}` only, no module paths): if a future case cannot be
written against the root re-exports alone, the frozen surface is incomplete and
`lib.rs` is what gets fixed.

### Changed — before 0.2.0

- The crate-root re-exports include the `fragment` verbs (`build_fragment_tree`,
  `read_fragment_tree`, `walk_hashes`) and `store::list_partitions`. They were
  reachable only through module paths, which left the "frozen surface"
  ambiguous. Additive; nothing was removed.
- `src/lib.rs` documents the freeze boundary explicitly, including that this
  crate deliberately owns **no** manifest type.

### Added — the engine, as of 0.1.x

- The v2 content-addressing engine, relocated here from `slash-builder/bitchain`
  as a location fix, not a shape change. The dependency direction inverted: this
  crate does not depend on `bitchain`; `bitchain` depends on it.
- `addressing`: BLAKE3 `Hash` and `PartitionId`, with hex encode/decode
  throughout.
- `fragment`: `ChunkingProfile` (fixed-size and FastCDC), recursive
  fragmentation with a fixed 1024-child fanout, and the `build_fragment_tree` /
  `read_fragment_tree` / `walk_hashes` verbs.
- `store`: the `ImmutableStore` / `MutableStore` traits and `PartitionStore`,
  the reference local-filesystem packfile implementation, with per-partition
  dedup, seal-at-cap and `list_partitions` discovery.
- `store::packfile`: the Zstd-compressed packfile and index format, with hash
  verification on read.
- `backend`: async transport wrappers (`LocalBackend`, `S3Backend`,
  `HttpBackend`) over `AsyncImmutableStore`, for hosts needing non-blocking I/O.
- `tests/conformance.rs`: a CI-enforced conformance gate with cases for
  round-trip, content-address determinism, the on-disk integrity gate,
  fragment-tree round-trip, and GC reachability plus partition discovery.

### Notes

- **This crate owns no `Manifest`.** The manifest schema lives in the `bitchain`
  product, and `bitchain-volume` keeps a distinct flat manifest shape over the
  same engine. Two products, two manifest formats, one storage engine.
- **v1 (SHA-256) is not read by this crate.** A legacy read path, if one is
  ever needed, is a CLI-level decision in the product above.

[Unreleased]: https://github.com/slash-builder/storage-kit/compare/v0.3.1...HEAD
[0.2.0]: https://github.com/slash-builder/storage-kit/commits/main
