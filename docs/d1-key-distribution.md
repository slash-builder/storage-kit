# D-1: sealed storage, key distribution and signed heads

D-1 is the `storage_kit::d1` module together with the sealed-partition rules of the storage engine. It stores secrets and
small documents so that:

* a device can read exactly what the keys it was given open, and nothing else;
* a device that is removed from a realm gets no key made after its removal;
* a storage provider, relay or backup holds ciphertext, signed records and certificates, and no key;
* replicas that hold the same facts agree on every value, whatever order the facts reached them in.

This document says what the code does, what it guarantees and what it leaves to the caller. The code is the authority: each
byte layout below is written out in the module documentation of the file that reads and writes it, and each is covered by
a known-answer test or a test vector.

## 1. Who holds what

| Party | Holds | Never holds |
|---|---|---|
| **Realm root** | an Ed25519 signing key, kept offline; every device pins its public half | any partition key |
| **Steward** | `K_realm`; a signing key with a certificate from the realm root; its X25519 key | a device's seal key or device root |
| **Device** | its seal key, device root and identity key; the epoch keys it was granted; writer keys derived from the device root | `K_realm`; another device's keys |
| **Custodian** (any store or relay) | blocks, signed records, signed writer lists, certificates | any key |
| **Recovery Card** | `K_realm`, wrapped under a printed secret | |

A **realm** has a 32-byte realm id, chosen independently of the root key and bound into every signed object. A
**partition** is a named set of secrets (`person:<id>/private`, `household/<name>`, `household/stewardship`). Storage knows a
sealed partition only by an opaque 16-byte **tag**, a keyed function of `K_realm` and the partition's name; nobody without
`K_realm` can compute or list tags.

## 2. Keys

```text
K_realm  ->  K_epoch(tag, epoch)  ->  K_dek(block)
```

* `K_epoch` is a one-way, domain-separated BLAKE3 derivation from `K_realm`, the tag and the epoch. A device that holds a
  `K_epoch` cannot get `K_realm`, nor the key of another epoch or partition, from it.
* Every block has a fresh random `K_dek`, wrapped once under a key derived from its `K_epoch`.
* The steward **rotates** a partition (a new epoch, granted to every enrolled device) or **revokes** a device (removes it from
  the roster, then rotates). A removed device keeps the epochs it already holds, so it can still read what was written then,
  and receives no later epoch. `rekey_block` moves a block forward to the current epoch.
* **Disaster recovery.** `K_realm`, recovered from the printed Recovery Card, opens every block of every epoch with no
  surviving device (`PartitionState::open_with_realm`).
* Secret key types are zeroized on drop and print as `[redacted]`. `unsafe` code is forbidden in the module.

## 3. Blocks (format version 4)

```text
magic "benixos-d1-block-v4\0" || version(1) = 4 || tag(16) || u64be(epoch) || nonce(24) || lp(ciphertext)
                              || dek_wrap_nonce(24) || dek_wrap(48)
```

* The payload is XChaCha20-Poly1305 under `K_dek` and a random 24-byte nonce, over the plaintext padded with Padmé (at least
  256 bytes), so the stored length shows a size bucket and not the exact length. The associated data of the payload and of
  the key wrap each bind the version, tag and epoch, so a block cannot be moved to another partition or epoch.
* A block carries no device id, no secret name and no writer. In the clear it shows the tag, the epoch, the nonces and a size.
* Padding is removed only after authentication succeeds. The largest plaintext is 16 MiB less a 4-byte length prefix.
* A block's address is the BLAKE3 hash of its canonical bytes. The parser is strict: any other magic or version, a length
  that is not a padded size, a zero epoch, and trailing bytes are all refused.

## 4. Epoch grants

The steward gives a device a `K_epoch` as an **epoch grant**: `{tag, epoch, ledger_seq, enc, sealed, cert_serial,
signature}`. `sealed` holds the key, the partition's name and the device's writer generation, 184 bytes whatever the name,
HPKE-sealed (RFC 9180; DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305, base mode) to the device's X25519 seal key.

* A grant names no device. A device tries the grants stored for an epoch and keeps those that open with its key.
* The HPKE `info` binds the realm, tag, epoch and the recipient's own seal public key; the associated data binds the version,
  tag, epoch and ledger sequence. A grant cannot be reused for another realm, partition, epoch or device.
* The Ed25519 signature, by the certified steward key, covers every other field and the realm id, and is checked **before**
  the HPKE open: base mode does not authenticate the sender, so the signature is what ties a grant to the steward.
* A device **enrols** by signing its seal public key with its identity key, for a challenge the steward issued for that
  device in that partition (`SealKeyAttestation`). The steward enrols only a key that the realm's roster lists for that
  device, whose attestation verifies for this realm, partition, device, challenge and key, and whose seal key HPKE can
  use (no small-order point, no second spelling of one key). A bad key therefore cannot block a later rotation.
* A keyring bounds its work: at most 256 candidate grants for one `(tag, epoch)` in a batch (more refuses the batch) and at
  most 64 whose signature verified are tried, newest first.
* A keyring holds a grant as a fact about `(tag, epoch)`, and answers (the key of an epoch, the tag a name means, the write
  floor, the writer generation) from all the facts held, so the answer does not depend on arrival order. Grants that disagree
  with each other (two keys for one epoch, two names for one tag) are errors when they arrive and are held all the same:
  neither counts, and the disputed epoch holds no key.
* `DeviceKeyring::seal` refuses an epoch below the newest the device holds for the partition, so stale state cannot make a
  current device seal at an epoch a removed device can read. Reading is possible at any held epoch.
* `EpochGrant::issue` is crate-private; the steward issues grants through `PartitionState::{grant_epoch, rotate,
  revoke_device}`. The test-only `issue_for_tests` exists behind the `test-support` feature.

## 5. Steward certificates and revocation

A device pins one thing: the realm root's public key. The steward's signing key is certified by the root.

```text
certificate = realm_id(32) || u32be(serial) || steward_signing_pub(32) || steward_seal_pub(32) || signature(64)   (164 bytes)
revocation  = realm_id(32) || u32be(revoked serial) || u32be(successor serial) || signature(64)                  (104 bytes)
```

* Certificates and revocations are facts held by every replica (`CertStore`; `SharedCertStore` is the one set that a replica's
  keyring and partition stores share). A signature by a steward key counts while the certificate it names is held, chains to
  the root, is not revoked and is not faulted.
* **No clock.** A certificate has no validity period. Only a revocation ends one; a revocation is permanent and may reach a
  replica before or after the certificate.
* **A serial belongs to one certificate.** If a replica holds two valid certificates with one serial and different bodies, the
  serial is faulted: neither counts, in any order of arrival, and an alert hook is called. Both are kept and can be handed to
  a peer, so every replica reaches the same state.
* Revoking a certificate drops the keys a keyring holds only under it and voids the writer lists signed under it. The writer
  generation a keyring has recorded never moves back.
* Root and steward keys that are of small order, or not canonical encodings, are refused.

## 6. Writer keys

A device never signs records with its identity or seal key. For each partition it derives a **writer key** from its device
root, the realm id, the tag and the **writer generation** that the steward put in its grants. Writer keys of different
partitions are unrelated. The device root **must** be drawn anew at every enrolment (`DeviceSecrets::re_enrolled` does it), so
that a writer key never outlives an enrolment. That is a duty of the consumer: the steward never sees a device root, so the
crate cannot check it.

To have a key listed, the device presents a **registration**: the realm, tag, generation, writer public key and seal public
key, signed by the device's identity key, plus the writer key's own proof of possession (each under its own domain). Both
signatures are verified strictly. The decision to list a key belongs to the steward.

`DeviceSecrets` is the unit a device keeps and backs up: seal key, device root, backup id and, per partition, the highest
writer generation the device has been given (`85 + 20 n` bytes, `n <= 1024`). A version this code does not know is refused.

## 7. Records and the head rule

A value in a partition is a **CAS key**, a 16-byte id. Writing it makes a **record**:

```text
wire = tag(16) || key_id(16) || u64be rev || u64be epoch || u64be wseq || n(1) || parents[n](32) || target_block_hash(32)
       || writer_pub(32) || signature(64)                          (185 + 32 n bytes, n <= 16)
```

signed by the writer key (`verify_strict`). `wseq` counts the writer's own records on the key (1, 2, 3, ...). The steward signs
a **writer list** for each partition and epoch: at most 16 writer keys, `125 + 32 n` bytes, naming the steward certificate. The
lists are the whole authorisation input. A replica turns the facts it holds into a head, conflicts and a floor with a rule that
reads only the facts:

1. A record is **stored** only when it parses, its signature verifies, it is for this partition, the live list **for the
   record's own epoch** names its writer, its block is held and matches the record's tag and epoch, and every parent is
   stored. Its `rev` is `max(parent rev) + 1`, its epoch is not below a parent's, and its `wseq` continues the writer's own
   chain. A record that fails a check that depends only on the record, its block's header and its parents is invalid for
   good; one that lacks a fact waits.
2. The **floor** is the highest epoch `F` such that every epoch `1..=F` has a live list. A list is live while its certificate
   is held and neither revoked nor faulted. The writers of an epoch are the union of its live lists.
3. A writer on the list of some epoch and missing from a later one (up to `F`) is **removed** for good.
4. A writer's **fork count** on a key is its records on the key minus the distinct `wseq` values among them. Above three, the
   writer is **banned** on that key.
5. A record is **eligible** when its writer is on the list for `F`, not removed and not banned. The **candidates** are the
   eligible records that no other eligible record builds on. The **head** is the best candidate: current epoch before below
   the floor, then the highest `rev`, then the lowest record hash. The other candidates are the **conflicts**, settled by a
   merge record that names them. With no candidate there is no head.
6. Stored records that nothing eligible builds on are **orphans**: informational, never a head or a conflict.

Two replicas that hold the same facts give the same answers, however the facts arrived and however often they were offered.
A record that waits is not stored, not counted and not offered to peers; it may sit in a local buffer (1024 records and
17 MiB by default, the oldest dropped first) so it need not be offered again. The buffer never changes what is stored once the
missing facts arrive.

Revoking a steward certificate voids the lists it signed, so the floor and the stored set can shrink. Records that leave are
kept as **unadmitted** facts, never offered or counted, and return when lists that authorise them are live again (for
example those a successor steward issues).

Lists whose certificate is not yet held are kept **unchecked**, under their full bytes (at most four signatures per body, 256
per serial, 1024 in all). They are best effort: they can be refused, displaced or evicted and are lost on restart, and a peer
is never offered one. The delivery contract is that a certificate reaches a replica before the lists it signs, and that a
list that was lost is offered again once its certificate is held.

**Reading.** The rule reads no clock. `read_status` takes the newest ledger floor the caller holds, the time and whether the
device is at home. A floor older than 24 hours (7 days at home), or one that names an epoch for which the replica holds no live
list, answers `Stale`; the secret store then fails closed with `StaleFloor`, and nothing is read, written or uploaded until
the device reaches the ledger.

## 8. Secrets

A secret is one block under its own CAS key (a random `SecretId`). Its **name is inside the sealed value**: `version(1) ||
u16be(name length) || name || value`, a name of 1 to 128 UTF-8 bytes. Nothing a custodian holds names a secret. A device keeps
a **local index** from name to id, a cache rebuilt from the heads. It is not authenticated: a name with more than one id is a
conflict for the caller to settle, and names compare as bytes. Padding hides the length of a name only within a size bucket.

## 9. The outbox: one counter, one durable write

Everything a device signs goes through its **outbox** (`SecretStore::{put, create, resolve_conflict, upload_drafts}` or
`Outbox::{sign_write, sign_merge}`). The record signers that take no counter exist only with the `test-support` feature.

* For each writer key and CAS key the outbox keeps the highest `wseq` it has signed. The counter, the signed record and its
  block are made **durable in one write**, and only then is the record stored or returned. A write that cannot be made
  durable is not made. A write that was made and not confirmed is found on the next start and published from the disk. A
  retry sends the stored bytes, so nothing is sealed or signed twice.
* The outbox refuses to sign when the device's own store lacks records up to the counter (`WriterBehind`), in a partition for
  which the unit records no writer generation (`NoWriterGeneration`), and for a unit other than the one that made it.
  `DeviceSecrets::record_gen_persisted` records a generation: it stores the secrets before they change.
* **A lost outbox is not an empty one.** `Outbox::create` makes the outbox of a new unit once and refuses a unit that already
  records a generation. `open` refuses a missing state. `recover` makes an outbox for a unit whose state is gone and
  **requires a restore** in every partition before anything is signed.
* **Drafts** are writes made while the floor is stale. They are kept unsigned, listed by `Outbox::drafts` for the caller to
  keep, and sealed and signed once, at upload, at the newest epoch. A crash between signing and the caller dropping its copy
  gives a duplicate write, never a second record for one `wseq`.
* The state is replaced whole at each persist and is bounded: 1024 unpublished writes (64 MiB), 4096 counters, 1024 drafts
  (64 MiB). `FileDurable` writes a new file, syncs it, renames it over the old one and syncs the directory, under an
  exclusive lock.

## 10. Restoring a device

A device restored from a backup may have signed `wseq`s, under a generation, that the backup does not record. So a restored
device **signs nothing until the steward gives it a new generation**.

* `Outbox::open` takes the unit's secrets and the install marker that the caller found where backups do not reach. A unit
  without its marker, or with another unit's, counts as restored, and the outbox records a durable requirement: no partition
  signs until it has an accepted grant.
* For each partition the device sends a **restore request**: a fresh nonce, signed with its identity key. The steward answers
  only an enrolled device whose roster key verifies, for its own partition, once per nonce, at most 256 per enrolment (and
  at most 4,096 answered nonces are kept per device in all). The **restore grant** is HPKE-sealed to the device, carries the nonce and a generation **above every one ever
  issued to that device in that partition**, and is signed by the certified steward key. The device accepts it only for its
  own outstanding nonce and above its local floor, and clears the restore after storing the new generation. A grant works
  once.
* `finish_restore` ends the requirement only when every partition the unit has signed in, holds a generation for or has asked
  about is restored, and refuses an empty list. The caller then stores the install marker.
* A restore assumes the original unit is gone. If it may be alive, the steward revokes the device and enrols a fresh one.
* The steward keeps a **restore ledger** (highest generation issued per device and partition, answered nonces, next answer
  number), signed by its certified key and stored **before** a grant is returned. A steward that replaces another
  (`PartitionState::successor`) issues nothing until it has loaded the ledger, or has been told after a compromise that the
  ledger is lost. That is accepted only once the partition has rotated and every device in the roster was enrolled after the
  rotation; the condition cannot show that a device drew a new device root, because the steward never sees one. So a steward
  lifted this way starts every device at writer generation 2^31 (`POST_COMPROMISE_GENERATION_FLOOR`), and a restore grant is
  above it. The floor is written into the restore ledger, so a steward rebuilt from a ledger saved at any moment after the
  lift keeps it. A generation the earlier steward issued is below the floor (it would take 2^31 restores or bumps to
  reach it), so the lifted steward does not issue it again, whatever root a device brings. A steward rebuilt with no ledger
  at all has no floor until it is lifted again. The duty to draw a new root at every enrolment stays with the consumer. Two steward instances are joined with `merge_restore_ledger`, which never
  lowers anything. `PartitionState::new` is for the first steward of a partition and issues at once; a steward that replaces
  another, or is rebuilt, must be made with `successor`, which the crate cannot check.

## 11. Sealed partitions in the storage engine

`PartitionStore` keeps the rules for sealed partitions.

* A **sealed partition's id is its tag** (`PartitionId::from_tag`): one keyed value is the storage location, the
  key-derivation input and the associated data of its blocks. It is made with `PartitionStore::create_sealed(root, &tag,
  spec)`; `create` refuses a sealed spec. A person's partition and the stewardship partition must be sealed; a plaintext
  record for either is refused. The tag is stated by the caller, as learned from a verified grant, because this crate cannot
  recompute it.
* On a sealed partition `put` and `put_raw` accept only a well-formed D-1 block **of the partition's own tag**, and
  `write_manifest` (plaintext JSON) is refused. `write_sealed_manifest` stores a sealed block as `manifests/<name>.d1block`.
  The check is structural: it stops plaintext written by mistake and another partition's block; it does not prove
  encryption.
* `bind_sealed_tag` records in the local binding file only that an id is a sealed tag, so that a replica refuses a plaintext
  record for it. A replica with no binding cannot tell that a plaintext record belongs to a person; a sealed record is
  always handled correctly.
* **Remote backends.** `S3Backend` and `HttpBackend` are built from a `ReplicationTarget`, never a bare id. A sealed
  partition is always a target. A plaintext partition is a target only for a service subject, whose subject must match its
  id. On a sealed partition `put` checks the block before any request is made, and `presigned_put_url` is refused.
  `presigned_get_url` is unaffected.
* A subject id may not be empty, only white space, or hold a control or Unicode format character (such as a zero-width
  space).
* `list_manifests` on a sealed partition is an error, so a collector that marks only what it returns fails closed.
* Fragment trees write plaintext leaves and list nodes, so they fail closed on a sealed partition: seal the content, then
  `put` the block bytes.

## 12. Out of scope

* **Pairing**: how a device obtains the realm root it pins, how that key is persisted, and what happens when the root changes.
* **The roster**: the mapping from device ids to identity keys is an input (`IdentityRoster`); keeping it is the caller's.
* **Persisting the steward's state** (roster, restore ledger, keys ever listed) and the sealed stewardship partition that is to
  hold it. Section 13 lists the pieces.
* **Custody and transport** of blocks, records and lists, and the ledger that gives the freshness floor.
* **Garbage collection** of sealed partitions: their roots are sealed, so no collector can read them.
* **Traffic analysis**: the number, size bucket and timing of blocks are visible to a custodian.
* Where a device stores its seal key at rest.

## 13. Known limits

1. **The restore ledger can be rolled back.** A signature shows that a ledger is the steward's, not that it is the latest. A
   steward that holds nothing accepts an older, validly signed ledger. Within this crate: the ledger is stored before each
   grant leaves, and a steward that holds entries refuses a ledger that lost any. The work that remains lies outside it:
   1. keep the whole `PartitionState` (the epoch, the roster with each device's seal key and writer generation, **the retired
      seal keys**, the restore ledger, and the rotation flags) and the set of keys ever listed as one D-1 CAS key (or a small
      fixed set) in the sealed stewardship partition, written through the steward's own outbox; without the retired seal
      keys a rebuilt steward would enrol a removed device's old seal key again;
   2. return a grant only after that record is durable locally and accepted by at least one custodian;
   3. rebuild a steward by syncing the stewardship partition from every reachable custodian, requiring a fresh floor, taking
      the head, and refusing to grant while the ledger key has conflicts (join them first);
   4. publish the ledger's next answer number (`restore_seq`) where a rebuilt steward can read it, and check it with
      `require_restore_seq_at_least`;
   5. after a compromise, treat the ledger as lost: rotate, enrol every device again with a **fresh `DeviceSecrets`** (a new
      seal key and device root), then lift the refusal; the generation floor after the lift is in section 10;
   6. remove a retired generation's keys from the writer lists at the next rotation, driven by the roster.
2. **A ledger signed under a certificate that has since been revoked is refused.** A planned replacement loads the ledger
   while both certificates count; after a compromise the ledger is treated as lost (item 5 above).
3. **A sealed manifest can be written back to an older value.** No security state (a roster, a ledger, a counter, an install
   marker) is kept in one.
4. **`record_gen_persisted` trusts its closure.** `persist` must make the secrets durable where they survive a reinstall and
   return `Ok` only then; a closure that returns `Ok` without writing lets a reinstalled unit sign `wseq` values it has signed
   before, which bans its writer key on those secrets until it is restored.
5. **A steward that replaces another must be made with `successor`.** `PartitionState::new` issues at once, and the crate
   cannot tell a first steward from a replacement.
6. **Revocation does not reach other replicas by itself.** A steward-signed roster and floor record that replicas adopt is
   part of the work in item 1.
7. **A sealed partition's tag is stated by the caller.**
8. **Unchecked writer lists and the waiting buffer are best effort** (section 7).
9. **`create` with a sealed spec fails at run time, not at compile time.**
10. **The low-level block API does not enforce the write floor.** `EpochGrant::open` returns a `KEpoch` that
   `D1Block::seal` accepts at any epoch; the floor is enforced by `DeviceKeyring::seal` and the secret store.
11. **Windows.** `FileDurable` flushes the renamed file; the durability of the rename itself is not guaranteed there, so
   after a power loss an older state may be found (treat such a restart as a restore). D-1 has not been run on Windows.
12. **Dependencies.** `hpke` has no third-party audit that this project could verify; it is widely used and maintained.

## 14. Features and dependencies

`test-support` exposes record signers, grant constructors and a ledger signer that bypass the outbox and the steward's checks.
It is for tests. Cargo unifies features across a dependency graph, so it must appear only under `[dev-dependencies]`; a test
reads `cargo metadata` for every manifest in the repository to check that.

D-1 uses `hpke` 0.15.3 (pinned), `chacha20poly1305` 0.11, `ed25519-dalek` 3, `curve25519-dalek` 5.1 or later, `blake3` and
`zeroize`; no primitive is written by hand. The block AEAD bytes are fixed by a known-answer test (the example of
draft-irtf-cfrg-xchacha, appendix A.3.1), and the record, writer list and head-rule formats by vectors under `tests/vectors`.
The decoders are exercised with mutated valid encodings by a randomised test (`tests/d1_decoder_fuzz.rs`).
