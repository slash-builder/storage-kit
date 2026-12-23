//! What a device keeps so that it never signs the same `wseq` twice: its write counter, and the records it has signed and
//! not yet published.
//!
//! A writer's records on one key form a chain: each carries `wseq`, one more than the writer's own previous record on that
//! key, and two different records with one `wseq` are a fork, which the rule counts against the
//! writer and bans after a few. A device must therefore never sign a second record for a `wseq` that a signed record has
//! already left the device under, whatever crashes in between, and must never skip one (a record whose `wseq` does not
//! continue the writer's own chain is invalid for good).
//!
//! The [`Outbox`] keeps, per `(writer key, key id)`, the **highest `wseq` it has signed**, and the signed records (with
//! their blocks) that have not been published. Both are one durable state ([`Durable`]), replaced as a whole. **Every
//! signature of a device goes through it**: [`Outbox::sign_write`] and [`Outbox::sign_merge`] are the only ways to sign a
//! record for a store, and [`super::secrets::SecretStore::put`], `create`, `resolve_conflict` and `upload_drafts` use them.
//! Nothing signed leaves the signing routine (is stored, returned, logged or sent) before the durable write has succeeded.
//!
//! 1. the next record is signed (not stored);
//! 2. the counter and the signed record with its block are made durable **in one write**;
//! 3. only then is the record stored locally and handed out ([`SignedWrite`]) for publication.
//!
//! So a signature that has left the device is always in the durable state, with a counter that covers it. A crash before
//! step 2 loses a signature that was never seen by anyone, and the next write signs that `wseq` for the first time; a crash
//! after step 2 resumes publishing the persisted bytes, and the next write signs the next `wseq`. A durable write that
//! reports failure leaves the in-memory state as it was and hands nothing out.
//!
//! A retry **re-sends the persisted bytes** ([`Outbox::unpublished`]); nothing is re-sealed or re-signed.
//!
//! The counter is also a floor for the local store: the device refuses to sign while the store does not hold its own
//! record at the counter ([`D1Error::WriterBehind`]), because a record that does not continue the chain it has already
//! signed is invalid. A device whose store was lost takes its own records back in (the unpublished ones from
//! [`Outbox::restore_into`], the published ones from a peer) before it writes again. The counter never goes down.
//!
//! One outbox serves one device: [`FileDurable`] holds an exclusive lock on its file while it is open, so a second process
//! cannot sign beside it with the same counter.
//!
//! ## A lost outbox
//! The counter lives in the outbox's file, and the unit's secrets (with its install marker) live somewhere else; an
//! app reinstall that keeps the keychain and drops the app's files loses one and keeps the other. An empty outbox would
//! start the counter again at 0, so **an outbox is never made by opening nothing**:
//! * [`Outbox::create`] makes the outbox of a new unit, once. It refuses a state that exists ([`D1Error::OutboxExists`])
//!   and a unit whose secrets already record a writer generation ([`D1Error::OutboxMissing`]): a unit that has been
//!   granted a generation has a key it may have signed with, so its outbox cannot be new. Create the outbox when the unit
//!   is made, before its first grant is recorded.
//! * [`Outbox::open`] refuses a missing state ([`D1Error::OutboxMissing`]), and a state that is another unit's. The state
//!   carries the unit's install marker for that.
//! * [`Outbox::recover`] makes the outbox of a unit whose state is gone: it **requires a restore** in every partition, so
//!   the steward gives the unit a new writer generation (a new key, a counter of its own) before it signs anything.
//!
//! The record of what recording a generation means is [`DeviceSecrets::record_gen_persisted`]: a consumer that does not call it
//! when it accepts a grant leaves a unit that `create` takes for new. **So the outbox does not sign in a partition for which
//! the secrets record no generation** ([`D1Error::NoWriterGeneration`]; every signing call takes the unit's secrets): a
//! consumer that never records one can sign nothing, and cannot reach the state in which a lost outbox looks new. After a
//! restore the generation is recorded by [`Outbox::accept_restore`].
//!
//! ## Drafts
//! A write made while the floor is not fresh is kept as an unsigned [`Draft`] (a secret's id, name and plaintext), in
//! memory. A draft is sealed and signed **once, at upload** ([`super::secrets::SecretStore::upload_drafts`]), at the newest
//! epoch the device holds, continuing the writer's own chain; it never became a record before that. The outbox's durable
//! state holds no plaintext: drafts that must survive a restart are the caller's to keep, in its own encrypted storage;
//! [`Outbox::drafts`] lists them, with their ids, for that.
//!
//! **The crash window.** A draft is dropped from the outbox when its record is signed and durable. A caller that keeps its
//! own copy and deletes it only after `upload_drafts` returns (naming the draft in [`super::secrets::UploadReport::signed`])
//! can crash in between: on restart the copy is a draft again, and is signed again as a **new** record with the next
//! `wseq`. That is a duplicate write of the same secret (the later one wins), never a fork: no `wseq` is signed twice.
//!
//! ## Restore
//! A device restored from a backup must not write with a writer generation it may already have used. [`Outbox::open`]
//! works the unit's [`RestoreStatus`] out of its secrets and the install marker the caller found: opened as `Restored`,
//! the outbox records, durably, that **a restore is required**,
//! and signs in **no** partition until that partition has an accepted restore grant. Per partition it keeps the nonce of the
//! restore the device is waiting on ([`Outbox::request_restore`]); while one is outstanding, or the partition has not been
//! restored, signing is refused ([`D1Error::RestorePending`]), so neither a write, a merge, a draft upload nor a retry signs
//! anything there. A partition is cleared only by the steward's grant for its nonce ([`Outbox::accept_restore`], see
//! [`super::restore`]), after the new generation is durable in the device's secrets. The state is durable with the
//! counters: a restart does not forget it. When every partition the unit has signed in, holds a writer generation for or is
//! waiting on has been restored the caller calls [`Outbox::finish_restore`], naming them (it refuses an empty or a partial
//! list), and then stores the unit's install marker; a device that forgets the marker opens as `Restored` again, finds the
//! requirement already satisfied for the partitions it has cleared, and does not ask again.
//!
//! ## Size
//! The state is replaced whole on every persist, so a persist costs the size of the state. It is bounded: at most
//! [`MAX_UNPUBLISHED`] unpublished writes and [`MAX_UNPUBLISHED_BYTES`] bytes of them (records and blocks), at most
//! [`MAX_COUNTERS`] counters, and [`MAX_RESTORES`] restores; drafts, which are in memory, hold at most [`MAX_DRAFTS`] drafts
//! and [`MAX_DRAFT_BYTES`] bytes. Signing past a bound is [`D1Error::TooLarge`] with the bound in the message: publish
//! (and [`Outbox::mark_published`]) first. An append-only state file was not made: a rewrite of at most
//! [`MAX_UNPUBLISHED_BYTES`] per write is the cost of a state that is always one self-checking file.
//!
//! ## Windows
//! **Open item.** [`FileDurable`] flushes the renamed file on Windows (`FlushFileBuffers` through `File::sync_all`), the
//! most `std` offers. That makes the file's data durable. The rename itself (`MoveFileExW` without
//! `MOVEFILE_WRITE_THROUGH`, which is what `std::fs::rename` calls) has no documented guarantee that its directory entry is
//! durable after a power loss, so a state that was handed out could revert to the one before it. The documented way is
//! `MoveFileExW` with `MOVEFILE_WRITE_THROUGH` or `ReplaceFileW`, which needs a native call; none is added here. Until a
//! Windows consumer exists and the call is tested on Windows, treat durability there as best effort. This was not run on
//! Windows.
//!
//! ## Bytes
//! ```text
//! magic "benixos-d1 outbox v4\0" || unit(16) || u32be(n) || n x ( writer_pub(32) || key_id(16) || u64be(wseq) )   (ascending)
//!                                || u32be(m) || m x ( u32be(len) || record || u32be(len) || block )
//!                                || u32be(k) || k x ( tag(16) || nonce(16) )                         (ascending tag)
//!                                || required(1: 0 or 1) || u32be(c) || c x tag(16)                   (ascending tag)
//!                                || u32be(s) || s x tag(16)                                          (ascending tag)
//! ```
//! `unit` is the install marker of the unit the state belongs to. The `c` tags are the partitions cleared since the restore
//! was required, and the `s` tags are the partitions the outbox has signed in.
//!
//! A state of another version is refused, and a refused state is lost only if its file is removed by hand. A later format
//! needs a migration, or a path that asks for a restore.
//! An unknown magic, a count over the bound, a length that is not exactly what the counts say, entries out of order, a
//! record or block that does not parse, a block that is not the record's, or a counter below a signed record it holds is
//! refused: damaged state is an error, never an empty outbox (an empty one would let the counter start again).

use super::block::D1Block;
use super::device::{DeviceSecrets, InstallMarker, RestoreStatus};
use super::error::{D1Error, D1Result};
use super::head::CasMutableStore;
use super::keys::{PartitionTag, PARTITION_TAG_LEN};
use super::mutable::{CasUpdate, KEY_ID_LEN};
use super::restore::{RestoreGrant, RestoreNonce, RestoreRequest, RESTORE_NONCE_LEN};
use super::secrets::SecretId;
use super::writer::WriterKey;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

const MAGIC: &[u8] = b"benixos-d1 outbox v4\0";
/// The most `(writer, key)` counters one outbox keeps.
pub const MAX_COUNTERS: usize = 4096;
/// The most signed, unpublished writes one outbox keeps: past it, signing is refused until some are published.
pub const MAX_UNPUBLISHED: usize = 1024;
/// The most restores one outbox waits on (one per partition).
pub const MAX_RESTORES: usize = super::device::MAX_TRACKED_PARTITIONS;
/// The most bytes (records and blocks) the unpublished writes of one outbox hold: the cost of a persist is at most this.
pub const MAX_UNPUBLISHED_BYTES: usize = 64 * 1024 * 1024;
/// The most drafts one outbox keeps.
pub const MAX_DRAFTS: usize = 1024;
/// The most bytes the values of all the drafts of one outbox hold.
pub const MAX_DRAFT_BYTES: usize = 64 * 1024 * 1024;
/// The most bytes in a draft's value.
pub const MAX_DRAFT_VALUE: usize = 1024 * 1024;

/// Somewhere to put the outbox's state so that it survives a crash.
pub trait Durable {
    /// Replace the stored state with `bytes`. When this returns `Ok` the bytes survive a crash. On `Err` the caller treats
    /// the write as not done (whether or not it landed: either is safe, see the module docs).
    fn persist(&mut self, bytes: &[u8]) -> D1Result<()>;
    /// The last state that was persisted, if any.
    fn load(&self) -> D1Result<Option<Vec<u8>>>;
}

#[derive(Default)]
struct MemoryInner {
    bytes: Option<Vec<u8>>,
    writes: usize,
    /// Fail the persist that is this many persists away (0 = the next one); `None` for never.
    fail_in: Option<usize>,
    /// If it fails, the bytes still land (a write that was done and not reported).
    land_anyway: bool,
}

/// A [`Durable`] in memory whose clones share one "disk", which survives dropping the [`Outbox`]: for tests, and for a
/// caller that persists the state itself. [`MemoryDurable::fail_in`] makes a persist fail.
#[derive(Clone, Default)]
pub struct MemoryDurable(Arc<Mutex<MemoryInner>>);

impl MemoryDurable {
    pub fn new() -> Self {
        Self::default()
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, MemoryInner> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Make the persist that is `n` persists away fail (`n = 0` is the next one). With `land_anyway` the bytes are stored
    /// all the same, as when a write was done and its confirmation was lost.
    pub fn fail_in(&self, n: usize, land_anyway: bool) {
        let mut g = self.inner();
        g.fail_in = Some(n);
        g.land_anyway = land_anyway;
    }

    /// How many persists have succeeded.
    pub fn writes(&self) -> usize {
        self.inner().writes
    }

    /// The bytes now on the "disk".
    pub fn bytes(&self) -> Option<Vec<u8>> {
        self.inner().bytes.clone()
    }

    /// Put bytes on the "disk" as they are (to test what damaged state does).
    pub fn put_raw(&self, bytes: Vec<u8>) {
        self.inner().bytes = Some(bytes);
    }
}

impl Durable for MemoryDurable {
    fn persist(&mut self, bytes: &[u8]) -> D1Result<()> {
        let mut g = self.inner();
        match g.fail_in {
            Some(0) => {
                g.fail_in = None;
                if g.land_anyway {
                    g.bytes = Some(bytes.to_vec());
                }
                return Err(D1Error::Durable("the write failed".into()));
            }
            Some(n) => g.fail_in = Some(n - 1),
            None => {}
        }
        g.bytes = Some(bytes.to_vec());
        g.writes += 1;
        Ok(())
    }

    fn load(&self) -> D1Result<Option<Vec<u8>>> {
        Ok(self.inner().bytes.clone())
    }
}

/// A [`Durable`] in one file: each persist writes a new file beside it, syncs it, renames it over the old one and syncs the
/// directory, so the file is always the old state or the new one. The file is locked exclusively while this value lives.
pub struct FileDurable {
    path: PathBuf,
    // Held for its lock, released when the file is closed.
    _lock: std::fs::File,
}

fn io(what: &str, e: std::io::Error) -> D1Error {
    D1Error::Durable(format!("{what}: {e}"))
}

impl FileDurable {
    /// Open the state at `path` (it need not exist yet), taking the lock `path.lock`; another process (or another
    /// `FileDurable` for the same path) holding it is an error.
    pub fn open(path: impl AsRef<Path>) -> D1Result<Self> {
        let path = path.as_ref().to_path_buf();
        let mut lock_path = path.clone().into_os_string();
        lock_path.push(".lock");
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_path)
            .map_err(|e| io("open the lock file", e))?;
        lock.try_lock()
            .map_err(|_| D1Error::Durable("the outbox is in use by another holder".into()))?;
        Ok(Self { path, _lock: lock })
    }

    fn tmp_path(&self) -> PathBuf {
        let mut p = self.path.clone().into_os_string();
        p.push(".tmp");
        PathBuf::from(p)
    }
}

/// Make the rename that replaced `path` durable.
///
/// * **Unix:** the directory that holds the entry is opened and synced (`sync_directory`).
/// * **Elsewhere (Windows):** a directory cannot be opened as a file there (the standard library's `File::open` is refused
///   with "access denied"), so the renamed file itself is opened for writing and flushed (`sync_file`,
///   `FlushFileBuffers`), which on NTFS writes the file's data and metadata through the journal. That is what the platform
///   offers without another dependency. A failure to flush is a failed persist, never ignored, so nothing is handed out on
///   it.
///
/// **On Windows the durability of the rename itself is not guaranteed**: the flush covers the renamed file, and the platform
/// does not document that the directory entry reaches the disk with it. After a power loss the old state may be found. The
/// outbox then reads a state that is older than what it has handed out, so a device on Windows should treat a restart after
/// a power loss as a restore, which [`Outbox::open`] does for a unit it is given no install marker for.
#[cfg(unix)]
fn sync_rename(path: &Path) -> D1Result<()> {
    sync_directory(path)
}

/// See above: the platform's way to make the rename durable is to flush the renamed file.
#[cfg(not(unix))]
fn sync_rename(path: &Path) -> D1Result<()> {
    sync_file(path)
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> D1Result<()> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| io("sync the directory", e))
}

/// Flush the file at `path`. Used on every platform but Unix; the tests also run it on Unix.
#[cfg(any(not(unix), test))]
fn sync_file(path: &Path) -> D1Result<()> {
    std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .and_then(|f| f.sync_all())
        .map_err(|e| io("sync the renamed file", e))
}

impl Durable for FileDurable {
    fn persist(&mut self, bytes: &[u8]) -> D1Result<()> {
        use std::io::Write;
        let tmp = self.tmp_path();
        let mut f = std::fs::File::create(&tmp).map_err(|e| io("create", e))?;
        f.write_all(bytes).map_err(|e| io("write", e))?;
        f.sync_all().map_err(|e| io("sync", e))?;
        drop(f);
        std::fs::rename(&tmp, &self.path).map_err(|e| io("rename", e))?;
        sync_rename(&self.path)
    }

    fn load(&self) -> D1Result<Option<Vec<u8>>> {
        match std::fs::read(&self.path) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io("read", e)),
        }
    }
}

/// A record the device has signed, with its block: what is published, and re-sent unchanged on a retry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedWrite {
    pub record: CasUpdate,
    /// The canonical bytes of the block the record names.
    pub block: Vec<u8>,
}

impl SignedWrite {
    pub fn record_hash(&self) -> [u8; 32] {
        self.record.record_hash()
    }
}

/// A write that has not been sealed or signed: a secret's id, name and plaintext value, kept until upload.
pub struct Draft {
    pub id: SecretId,
    pub name: String,
    pub value: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for Draft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Draft([redacted])")
    }
}

type Slot = ([u8; 32], [u8; KEY_ID_LEN]);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct State {
    /// The install marker of the unit this state belongs to.
    unit: [u8; 16],
    counters: BTreeMap<Slot, u64>,
    signed: Vec<SignedWrite>,
    /// The restore each partition is waiting on: the nonce of the outstanding request.
    restore: BTreeMap<PartitionTag, RestoreNonce>,
    /// The unit was restored: no partition signs until it is in `restored`.
    restore_required: bool,
    /// The partitions whose restore grant was accepted since `restore_required` was set.
    restored: BTreeSet<PartitionTag>,
    /// The partitions the outbox has signed in: the ones a restore must cover.
    signed_in: BTreeSet<PartitionTag>,
}

impl State {
    fn signed_bytes(&self) -> usize {
        self.signed
            .iter()
            .map(|w| w.record.to_bytes().len() + w.block.len())
            .sum()
    }
}

impl State {
    fn to_bytes(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&self.unit);
        out.extend_from_slice(&(self.counters.len() as u32).to_be_bytes());
        for ((writer, key), wseq) in &self.counters {
            out.extend_from_slice(writer);
            out.extend_from_slice(key);
            out.extend_from_slice(&wseq.to_be_bytes());
        }
        out.extend_from_slice(&(self.signed.len() as u32).to_be_bytes());
        for w in &self.signed {
            let rec = w.record.to_bytes();
            out.extend_from_slice(&(rec.len() as u32).to_be_bytes());
            out.extend_from_slice(&rec);
            out.extend_from_slice(&(w.block.len() as u32).to_be_bytes());
            out.extend_from_slice(&w.block);
        }
        out.extend_from_slice(&(self.restore.len() as u32).to_be_bytes());
        for (tag, nonce) in &self.restore {
            out.extend_from_slice(tag.as_bytes());
            out.extend_from_slice(nonce);
        }
        out.push(u8::from(self.restore_required));
        out.extend_from_slice(&(self.restored.len() as u32).to_be_bytes());
        for tag in &self.restored {
            out.extend_from_slice(tag.as_bytes());
        }
        out.extend_from_slice(&(self.signed_in.len() as u32).to_be_bytes());
        for tag in &self.signed_in {
            out.extend_from_slice(tag.as_bytes());
        }
        out
    }

    fn from_bytes(bytes: &[u8]) -> D1Result<Self> {
        Self::from_bytes_capped(bytes, MAX_UNPUBLISHED_BYTES)
    }

    /// [`State::from_bytes`] with the bound on the bytes of unpublished writes given (the bound is exact: a state of that
    /// many bytes is read).
    fn from_bytes_capped(bytes: &[u8], cap: usize) -> D1Result<Self> {
        use super::crypto::Reader;
        let bad = |what: &str| D1Error::InvalidOutbox(what.to_string());
        let mut r = Reader::new(bytes);
        if r.take(MAGIC.len()).map_err(|_| bad("truncated"))? != MAGIC {
            return Err(bad("an unknown magic or version"));
        }
        let unit = r.array::<16>().map_err(|_| bad("truncated"))?;
        let n = r.u32().map_err(|_| bad("truncated"))? as usize;
        if n > MAX_COUNTERS {
            return Err(bad("too many counters"));
        }
        let mut counters = BTreeMap::new();
        let mut previous: Option<Slot> = None;
        for _ in 0..n {
            let writer = r.array::<32>().map_err(|_| bad("truncated"))?;
            let key = r.array::<KEY_ID_LEN>().map_err(|_| bad("truncated"))?;
            let wseq = r.u64().map_err(|_| bad("truncated"))?;
            if previous.is_some_and(|p| p >= (writer, key)) {
                return Err(bad("counters out of order or twice"));
            }
            previous = Some((writer, key));
            counters.insert((writer, key), wseq);
        }
        let m = r.u32().map_err(|_| bad("truncated"))? as usize;
        if m > MAX_UNPUBLISHED {
            return Err(bad("too many signed writes"));
        }
        let mut signed: Vec<SignedWrite> = Vec::new();
        for _ in 0..m {
            let len = r.u32().map_err(|_| bad("truncated"))? as usize;
            let record = CasUpdate::from_bytes(r.take(len).map_err(|_| bad("truncated"))?)?;
            let len = r.u32().map_err(|_| bad("truncated"))? as usize;
            let block = r.take(len).map_err(|_| bad("truncated"))?.to_vec();
            if *blake3::hash(&block).as_bytes() != record.target_block_hash {
                return Err(bad("a block that is not the record's"));
            }
            D1Block::from_canonical_bytes(&block)?;
            let at = counters.get(&(record.writer_pub, record.key_id)).copied();
            if at.is_none_or(|c| c < record.wseq) {
                return Err(bad("a counter below a signed record"));
            }
            if signed
                .iter()
                .any(|s| s.record_hash() == record.record_hash())
            {
                return Err(bad("a signed write twice"));
            }
            signed.push(SignedWrite { record, block });
        }
        let k = r.u32().map_err(|_| bad("truncated"))? as usize;
        if k > MAX_RESTORES {
            return Err(bad("too many restores"));
        }
        let mut restore = BTreeMap::new();
        let mut previous: Option<[u8; PARTITION_TAG_LEN]> = None;
        for _ in 0..k {
            let tag = r
                .array::<PARTITION_TAG_LEN>()
                .map_err(|_| bad("truncated"))?;
            let nonce = r
                .array::<RESTORE_NONCE_LEN>()
                .map_err(|_| bad("truncated"))?;
            if previous.is_some_and(|p| p >= tag) {
                return Err(bad("restores out of order or twice"));
            }
            previous = Some(tag);
            restore.insert(PartitionTag::from_bytes(tag), nonce);
        }
        let restore_required = match r.take(1).map_err(|_| bad("truncated"))?[0] {
            0 => false,
            1 => true,
            _ => return Err(bad("a restore flag that is neither 0 nor 1")),
        };
        let c = r.u32().map_err(|_| bad("truncated"))? as usize;
        if c > MAX_RESTORES {
            return Err(bad("too many restored partitions"));
        }
        let mut restored = BTreeSet::new();
        let mut previous: Option<[u8; PARTITION_TAG_LEN]> = None;
        for _ in 0..c {
            let tag = r
                .array::<PARTITION_TAG_LEN>()
                .map_err(|_| bad("truncated"))?;
            if previous.is_some_and(|p| p >= tag) {
                return Err(bad("restored partitions out of order or twice"));
            }
            previous = Some(tag);
            restored.insert(PartitionTag::from_bytes(tag));
        }
        if !restore_required && c > 0 {
            return Err(bad("restored partitions without a restore"));
        }
        let t = r.u32().map_err(|_| bad("truncated"))? as usize;
        if t > MAX_RESTORES {
            return Err(bad("too many partitions signed in"));
        }
        let mut signed_in = BTreeSet::new();
        let mut previous: Option<[u8; PARTITION_TAG_LEN]> = None;
        for _ in 0..t {
            let tag = r
                .array::<PARTITION_TAG_LEN>()
                .map_err(|_| bad("truncated"))?;
            if previous.is_some_and(|p| p >= tag) {
                return Err(bad("partitions signed in out of order or twice"));
            }
            previous = Some(tag);
            signed_in.insert(PartitionTag::from_bytes(tag));
        }
        r.finish().map_err(|_| bad("trailing bytes"))?;
        let state = State {
            unit,
            counters,
            signed,
            restore,
            restore_required,
            restored,
            signed_in,
        };
        if state.signed_bytes() > cap {
            return Err(bad("too many bytes of signed writes"));
        }
        Ok(state)
    }
}

/// See the module docs.
pub struct Outbox<D: Durable> {
    durable: D,
    state: State,
    drafts: Vec<Draft>,
    max_unpublished: usize,
    max_counters: usize,
    max_unpublished_bytes: usize,
}

impl<D: Durable> Outbox<D> {
    fn new_state(durable: D, unit: &DeviceSecrets, restore_required: bool) -> Self {
        Self {
            durable,
            state: State {
                unit: *unit.install_marker().as_bytes(),
                restore_required,
                ..State::default()
            },
            drafts: Vec::new(),
            max_unpublished: MAX_UNPUBLISHED,
            max_counters: MAX_COUNTERS,
            max_unpublished_bytes: MAX_UNPUBLISHED_BYTES,
        }
    }

    /// Make the outbox of a **new unit**: once, when the unit is made, before any writer generation is recorded in its
    /// secrets. Refused with [`D1Error::OutboxExists`] if `durable` holds a state already, and with
    /// [`D1Error::OutboxMissing`] if the secrets record a writer generation (a unit that was granted one may have signed:
    /// its outbox is lost, not new; [`Outbox::recover`] it). The empty state is made durable before this returns.
    pub fn create(durable: D, secrets: &DeviceSecrets) -> D1Result<Self> {
        if durable.load()?.is_some() {
            return Err(D1Error::OutboxExists);
        }
        if secrets.max_gens().next().is_some() {
            return Err(D1Error::OutboxMissing);
        }
        let mut outbox = Self::new_state(durable, secrets, false);
        outbox.save()?;
        Ok(outbox)
    }

    /// Make the outbox of a unit **whose state is gone** (the secrets are kept and the file is not): a new state that
    /// **requires a restore** in every partition, so that nothing is signed until the steward gives the unit a new writer
    /// generation, which has a key and a counter of its own. Refused with [`D1Error::OutboxExists`] if `durable` holds a
    /// state; a damaged state is removed by the caller first. Also the way to open a unit whose outbox was not backed up
    /// with its secrets.
    pub fn recover(durable: D, secrets: &DeviceSecrets) -> D1Result<Self> {
        if durable.load()?.is_some() {
            return Err(D1Error::OutboxExists);
        }
        let mut outbox = Self::new_state(durable, secrets, true);
        outbox.save()?;
        Ok(outbox)
    }

    /// Open the outbox kept in `durable`: its counters and its unpublished signed writes. **Nothing stored is an error**
    /// ([`D1Error::OutboxMissing`]), never a new outbox: see [`Outbox::create`] and [`Outbox::recover`]. A state that is
    /// damaged, of another version, or another unit's is [`D1Error::InvalidOutbox`].
    ///
    /// Whether the unit was restored is worked out here, not given: `marker` is the install marker the caller found where
    /// backups do not reach (`None` if there was none), and [`DeviceSecrets::restore_status`] compares it with the secrets.
    /// **A unit that was restored requires a restore**: the outbox records that durably (an error if it cannot) and signs in
    /// no partition until the partition has an accepted restore grant ([`Outbox::request_restore`],
    /// [`Outbox::accept_restore`]). A requirement recorded earlier stays until [`Outbox::finish_restore`], whatever the
    /// marker says now.
    pub fn open(
        durable: D,
        secrets: &DeviceSecrets,
        marker: Option<&InstallMarker>,
    ) -> D1Result<Self> {
        let bytes = durable.load()?.ok_or(D1Error::OutboxMissing)?;
        let state = State::from_bytes(&bytes)?;
        if state.unit != *secrets.install_marker().as_bytes() {
            return Err(D1Error::InvalidOutbox(
                "the state belongs to another unit".into(),
            ));
        }
        let mut outbox = Self::new_state(durable, secrets, false);
        outbox.state = state;
        if secrets.restore_status(marker) == RestoreStatus::Restored
            && !outbox.state.restore_required
        {
            outbox.state.restore_required = true;
            outbox.state.restored.clear();
            if let Err(e) = outbox.save() {
                outbox.state.restore_required = false;
                return Err(e);
            }
        }
        Ok(outbox)
    }

    /// [`Outbox::open`] with smaller bounds than [`MAX_UNPUBLISHED`], [`MAX_COUNTERS`] and [`MAX_UNPUBLISHED_BYTES`]
    /// (never larger).
    pub fn open_with_limits(
        durable: D,
        secrets: &DeviceSecrets,
        marker: Option<&InstallMarker>,
        max_unpublished: usize,
        max_counters: usize,
        max_unpublished_bytes: usize,
    ) -> D1Result<Self> {
        let mut outbox = Self::open(durable, secrets, marker)?;
        outbox.max_unpublished = outbox.max_unpublished.min(max_unpublished);
        outbox.max_counters = outbox.max_counters.min(max_counters);
        outbox.max_unpublished_bytes = outbox.max_unpublished_bytes.min(max_unpublished_bytes);
        Ok(outbox)
    }

    fn save(&mut self) -> D1Result<()> {
        let bytes = self.state.to_bytes();
        self.durable.persist(&bytes)
    }

    /// The highest `wseq` this device has signed for `writer` on `key_id` (0 if none): the counter. It never goes down.
    pub fn counter(&self, writer: &[u8; 32], key_id: &[u8; KEY_ID_LEN]) -> u64 {
        self.state
            .counters
            .get(&(*writer, *key_id))
            .copied()
            .unwrap_or(0)
    }

    /// Sign the next record of `writer` on `key_id` for `block`, in the order the module docs give, and return it for
    /// publication. Refused, with nothing signed and nothing changed:
    ///
    /// * [`D1Error::RestorePending`] while the partition's restore is required and not accepted, or outstanding;
    /// * [`D1Error::NoWriterGeneration`] if `unit` (the secrets the writer key was derived from) records no writer
    ///   generation for the partition: the unit has not been given one (or its record of it was not made when the grant
    ///   was accepted), and an outbox that has lost its state cannot tell such a unit from a new one, so it signs nothing;
    /// * [`D1Error::WriterBehind`] if `store` holds `writer`'s records only up to a `wseq` below the counter (take in the
    ///   device's own records first: [`Outbox::restore_into`], or a sync);
    /// * what the head rule refuses (the writer is not eligible, the block is not for the floor, the floor is stale);
    /// * [`D1Error::TooLarge`] with [`MAX_UNPUBLISHED`] writes (or [`MAX_UNPUBLISHED_BYTES`] bytes of them) waiting to be
    ///   published, or [`MAX_COUNTERS`] counters;
    /// * [`D1Error::Durable`] if the state could not be made durable (the signed record is dropped unseen).
    pub fn sign_write(
        &mut self,
        unit: &DeviceSecrets,
        store: &mut CasMutableStore,
        writer: &WriterKey,
        key_id: [u8; KEY_ID_LEN],
        block: &D1Block,
    ) -> D1Result<SignedWrite> {
        self.sign(unit, store, writer, key_id, &[], block)
    }

    /// Settle conflicts of `key_id`: sign a merge record whose parents are the head, the `chosen` conflicts and the
    /// writer's own newest record, exactly as [`Outbox::sign_write`] signs a write (same counter, same order, same
    /// refusals). `chosen` must be a non-empty set of the key's current conflicts ([`D1Error::ConflictNotFound`]
    /// otherwise). On every replica that holds the merge it is the head and none of `chosen` is a conflict. A merge names at
    /// most [`super::mutable::MAX_PARENTS`] records, so settling more conflicts takes more than one merge.
    pub fn sign_merge(
        &mut self,
        unit: &DeviceSecrets,
        store: &mut CasMutableStore,
        writer: &WriterKey,
        key_id: [u8; KEY_ID_LEN],
        chosen: &[[u8; 32]],
        block: &D1Block,
    ) -> D1Result<SignedWrite> {
        store.check_chosen(&key_id, chosen)?;
        self.sign(unit, store, writer, key_id, chosen, block)
    }

    /// Whether the outbox may sign in the partition labelled `tag`.
    fn check_may_sign(&self, tag: &PartitionTag) -> D1Result<()> {
        if self.state.restore.contains_key(tag)
            || (self.state.restore_required && !self.state.restored.contains(tag))
        {
            return Err(D1Error::RestorePending);
        }
        Ok(())
    }

    fn sign(
        &mut self,
        unit: &DeviceSecrets,
        store: &mut CasMutableStore,
        writer: &WriterKey,
        key_id: [u8; KEY_ID_LEN],
        extra_parents: &[[u8; 32]],
        block: &D1Block,
    ) -> D1Result<SignedWrite> {
        store.sync_certificates();
        self.check_may_sign(store.tag())?;
        if *unit.install_marker().as_bytes() != self.state.unit {
            return Err(D1Error::InvalidOutbox(
                "the secrets are another unit's".into(),
            ));
        }
        if unit.max_gen(store.tag()).is_none() {
            return Err(D1Error::NoWriterGeneration);
        }
        let wp = writer.public().to_bytes();
        let slot = (wp, key_id);
        let signed_to = self.counter(&wp, &key_id);
        let held = store.own_latest_wseq(&key_id, &wp);
        if held < signed_to {
            return Err(D1Error::WriterBehind {
                held,
                signed: signed_to,
            });
        }
        if self.state.signed.len() >= self.max_unpublished {
            return Err(D1Error::TooLarge(format!(
                "{} signed writes are waiting to be published (the most is {})",
                self.state.signed.len(),
                self.max_unpublished
            )));
        }
        if !self.state.counters.contains_key(&slot)
            && self.state.counters.len() >= self.max_counters
        {
            return Err(D1Error::TooLarge("too many write counters".into()));
        }
        let record = store.prepare_write(writer, key_id, extra_parents, block)?;
        let write = SignedWrite {
            record,
            block: block.to_canonical_bytes(),
        };
        let held_bytes = self.state.signed_bytes();
        let added = write.record.to_bytes().len() + write.block.len();
        if held_bytes + added > self.max_unpublished_bytes {
            return Err(D1Error::TooLarge(format!(
                "{held_bytes} bytes of signed writes are waiting to be published and this one adds {added} (the most is {}): \
                 publish first",
                self.max_unpublished_bytes
            )));
        }
        let before = self.state.clone();
        self.state.counters.insert(slot, write.record.wseq);
        self.state.signed_in.insert(*store.tag());
        self.state.signed.push(write.clone());
        if let Err(e) = self.save() {
            self.state = before;
            return Err(e);
        }
        store.accept_prepared(write.record.clone(), block)?;
        Ok(write)
    }

    /// Ask the steward for a new writer generation in the partition labelled `tag`, because this device was restored
    /// ([`DeviceSecrets::restore_status`]): draw a fresh random nonce (replacing the outstanding one, if any), make it
    /// durable, and return the request signed with the device's identity key, to send to the steward. From the moment this
    /// returns `Ok` the outbox signs nothing in the partition until [`Outbox::accept_restore`] has cleared it. If the nonce
    /// cannot be made durable nothing is returned and nothing changes.
    pub fn request_restore(
        &mut self,
        identity: &ed25519_dalek::SigningKey,
        realm_id: &[u8; super::cert::REALM_ID_LEN],
        device_id: &str,
        tag: &PartitionTag,
        secrets: &DeviceSecrets,
    ) -> D1Result<RestoreRequest> {
        if self.state.restore_required && self.state.restored.contains(tag) {
            return Err(D1Error::InvalidRestore(
                "this partition has been restored already".into(),
            ));
        }
        if !self.state.restore.contains_key(tag) && self.state.restore.len() >= MAX_RESTORES {
            return Err(D1Error::TooLarge("too many restores".into()));
        }
        let nonce = super::restore::fresh_nonce()?;
        let request = RestoreRequest::sign(
            identity,
            realm_id,
            tag,
            device_id,
            secrets.install_marker().as_bytes(),
            &nonce,
        )?;
        let before = self.state.clone();
        self.state.restore.insert(*tag, nonce);
        if let Err(e) = self.save() {
            self.state = before;
            return Err(e);
        }
        Ok(request)
    }

    /// Whether the outbox signs nothing in the partition labelled `tag` for want of a restore: a request is outstanding,
    /// or the unit was restored ([`Outbox::open`]) and the partition has not been restored yet.
    pub fn restore_pending(&self, tag: &PartitionTag) -> bool {
        self.check_may_sign(tag).is_err()
    }

    /// Whether the unit was restored and [`Outbox::finish_restore`] has not been called.
    pub fn restore_required(&self) -> bool {
        self.state.restore_required
    }

    /// End the restore requirement, so that the outbox signs wherever it could before the restore. `partitions` names the
    /// partitions the unit writes to. It is refused ([`D1Error::RestorePending`], nothing changed) unless it is **not empty**,
    /// names **every partition the unit may have signed in** (the ones this outbox has signed in, the ones `secrets` holds a
    /// writer generation for, and the ones with a request outstanding) and **every one it names has an accepted restore
    /// grant**. A partition the unit never signed in and holds no generation for needs no restore, because there is
    /// nothing in it to reuse. Call it when they are all restored, **then store the unit's install marker**
    /// ([`DeviceSecrets::install_marker`]) where backups do not reach.
    pub fn finish_restore(
        &mut self,
        secrets: &DeviceSecrets,
        partitions: &[PartitionTag],
    ) -> D1Result<()> {
        if !self.state.restore_required {
            return Ok(());
        }
        let named: BTreeSet<PartitionTag> = partitions.iter().copied().collect();
        let needed: BTreeSet<PartitionTag> = self
            .state
            .signed_in
            .iter()
            .copied()
            .chain(self.state.restore.keys().copied())
            .chain(secrets.max_gens().map(|(tag, _)| tag))
            .collect();
        if named.is_empty()
            || !needed.is_subset(&named)
            || named.iter().any(|t| !self.state.restored.contains(t))
            || named.iter().any(|t| self.state.restore.contains_key(t))
        {
            return Err(D1Error::RestorePending);
        }
        let before = self.state.clone();
        self.state.restore_required = false;
        self.state.restored.clear();
        if let Err(e) = self.save() {
            self.state = before;
            return Err(e);
        }
        Ok(())
    }

    /// Clear the outstanding restore of a partition with the steward's grant for it. The grant must open with this device's
    /// seal key, be signed under a certificate in `certs` that counts, carry **the nonce of this outbox's outstanding request
    /// for that partition**, and carry a generation above the unit's local floor
    /// ([`DeviceSecrets::clears_restore`]); anything else, a grant for another device or for an earlier request included,
    /// is [`D1Error::InvalidRestore`] and changes nothing. Then the generation is recorded in `secrets` and
    /// `persist_secrets` is called with them, **and only if that succeeds** is the restore cleared; it returns the
    /// generation to derive the partition's writer key with. A grant clears a restore once: the nonce is gone.
    ///
    /// If `persist_secrets` fails nothing is cleared and the outbox still signs nothing in the partition. If clearing
    /// cannot be made durable the restore is cleared in memory and the error says so: after a restart the device
    /// asks again.
    pub fn accept_restore(
        &mut self,
        secrets: &mut DeviceSecrets,
        certs: &super::cert::CertStore,
        grant: &RestoreGrant,
        persist_secrets: impl FnOnce(&DeviceSecrets) -> D1Result<()>,
    ) -> D1Result<u32> {
        let opened = grant.open(certs, secrets.seal_key())?.ok_or_else(|| {
            D1Error::InvalidRestore("the grant is not addressed to this device".into())
        })?;
        match self.state.restore.get(&opened.tag) {
            Some(outstanding) if *outstanding == opened.nonce => {}
            Some(_) => {
                return Err(D1Error::InvalidRestore(
                    "the grant answers another request than the outstanding one".into(),
                ))
            }
            None => {
                return Err(D1Error::InvalidRestore(
                    "no restore is outstanding for this partition".into(),
                ))
            }
        }
        if !secrets.clears_restore(&opened.tag, opened.gen) {
            return Err(D1Error::InvalidRestore(
                "the generation does not exceed every generation this unit recorded".into(),
            ));
        }
        // The generation is durable before the restore is cleared: a crash in between leaves the restore outstanding.
        let mut next = DeviceSecrets::from_bytes(&secrets.to_bytes())?;
        next.record_gen(opened.tag, opened.gen)?;
        persist_secrets(&next)?;
        *secrets = next;
        self.state.restore.remove(&opened.tag);
        if self.state.restore_required {
            self.state.restored.insert(opened.tag);
        }
        self.save().map_err(|e| {
            D1Error::Durable(format!(
                "the generation was recorded and the restore is cleared in memory, but not on disk: {e}"
            ))
        })?;
        Ok(opened.gen)
    }

    /// The signed writes not yet marked published, oldest first: what to publish, and what to re-send, byte for byte, on a
    /// retry.
    pub fn unpublished(&self) -> &[SignedWrite] {
        &self.state.signed
    }

    /// The writes have reached a replica that keeps them: forget their bytes (the counter stays). Returns how many were
    /// forgotten. If the state cannot be made durable nothing is forgotten.
    pub fn mark_published(&mut self, hashes: &[[u8; 32]]) -> D1Result<usize> {
        let before = self.state.clone();
        self.state
            .signed
            .retain(|w| !hashes.contains(&w.record_hash()));
        let gone = before.signed.len() - self.state.signed.len();
        if gone > 0 {
            if let Err(e) = self.save() {
                self.state = before;
                return Err(e);
            }
        }
        Ok(gone)
    }

    /// Store the unpublished signed writes in `store` (a store that was lost and rebuilt): their records and blocks,
    /// unchanged. Returns how many were not stored before.
    pub fn restore_into(&self, store: &mut CasMutableStore) -> usize {
        store.sync_certificates();
        let mut stored = 0;
        for w in &self.state.signed {
            if store.apply_with_block(w.record.clone(), &w.block)
                == super::head::ApplyOutcome::Applied
            {
                stored += 1;
            }
        }
        stored
    }

    // ---- drafts --------------------------------------------------------------------------------------------------

    /// Keep a write that cannot be signed yet. Its name must be a valid secret name and its value at most
    /// [`MAX_DRAFT_VALUE`] bytes, and at most [`MAX_DRAFTS`] are kept.
    pub fn add_draft(&mut self, id: SecretId, name: &str, value: &[u8]) -> D1Result<()> {
        super::secrets::check_name(name)?;
        let held: usize = self.drafts.iter().map(|d| d.value.len()).sum();
        if value.len() > MAX_DRAFT_VALUE
            || self.drafts.len() >= MAX_DRAFTS
            || held + value.len() > MAX_DRAFT_BYTES
        {
            return Err(D1Error::TooLarge(format!(
                "a draft is too large, or too many (at most {MAX_DRAFTS} drafts, {MAX_DRAFT_VALUE} bytes each, \
                 {MAX_DRAFT_BYTES} bytes together)"
            )));
        }
        self.drafts.push(Draft {
            id,
            name: name.to_string(),
            value: Zeroizing::new(value.to_vec()),
        });
        Ok(())
    }

    /// The drafts that wait to be signed, oldest first, with their ids: what a caller persists (encrypted, in its own
    /// storage) so that they survive a restart. See the module docs for the crash window.
    pub fn drafts(&self) -> &[Draft] {
        &self.drafts
    }

    /// How many drafts wait to be signed.
    pub fn drafts_len(&self) -> usize {
        self.drafts.len()
    }

    /// The oldest draft, which is signed first.
    pub(crate) fn drafts_front(&self) -> Option<&Draft> {
        self.drafts.first()
    }

    /// Forget the oldest draft (it has been signed).
    pub(crate) fn drop_front_draft(&mut self) {
        if !self.drafts.is_empty() {
            self.drafts.remove(0);
        }
    }
}

impl<D: Durable> std::fmt::Debug for Outbox<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Outbox")
            .field("counters", &self.state.counters.len())
            .field("unpublished", &self.state.signed.len())
            .field("drafts", &self.drafts.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_state_of_exactly_the_byte_bound_is_read_and_one_byte_more_is_refused() {
        use crate::d1::block::D1Block;
        use crate::d1::keys::{DeviceRoot, KEpoch};
        use crate::d1::writer::derive_writer_key;
        let tag = PartitionTag::from_bytes([5; 16]);
        let key = derive_writer_key(&DeviceRoot::from_bytes([1; 32]), &[2; 32], &tag, 0);
        let block = D1Block::seal(&tag, 1, &KEpoch::from_bytes([3; 32]), b"x").unwrap();
        let record =
            CasUpdate::sign_as_writer(&key, &tag, [4; 16], 1, 1, 1, &[], block.content_hash())
                .unwrap();
        let mut state = State::default();
        state.counters.insert((key.public().to_bytes(), [4; 16]), 1);
        state.signed.push(SignedWrite {
            record,
            block: block.to_canonical_bytes(),
        });
        let (bytes, held) = (state.to_bytes(), state.signed_bytes());
        assert_eq!(State::from_bytes_capped(&bytes, held).unwrap(), state);
        assert!(State::from_bytes_capped(&bytes, held - 1).is_err());
    }

    #[test]
    fn both_ways_of_making_a_rename_durable_work_and_report_what_cannot_be_synced() {
        let dir = std::env::temp_dir().join(format!("d1-outbox-sync-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("state");
        std::fs::write(&file, b"x").unwrap();
        let missing = dir.join("missing");
        // The step `persist` takes after a rename, on this platform: it works for a renamed file, and it is an error,
        // not a silent success, for a path whose directory is not there (a step that did nothing would pass the first
        // and fail the second).
        sync_rename(&file).unwrap();
        assert!(matches!(
            sync_rename(&missing.join("x")),
            Err(D1Error::Durable(_))
        ));
        // The flush of a file works everywhere, and a file that is not there is an error.
        sync_file(&file).unwrap();
        assert!(matches!(sync_file(&missing), Err(D1Error::Durable(_))));
        // Only where a directory can be opened (Unix) is the directory itself synced.
        #[cfg(unix)]
        {
            sync_directory(&file).unwrap();
            // A path with no directory part is in the current directory, which is synced.
            sync_directory(Path::new("state-without-a-directory")).unwrap();
            assert!(matches!(
                sync_directory(&missing.join("x")),
                Err(D1Error::Durable(_))
            ));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
