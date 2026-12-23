//! The signed CAS record (format v2).
//!
//! A record says "this writer, in this partition, in this epoch, made `target_block_hash` the value of `key_id`, having
//! seen `parents`". Records form a DAG; whatever replicas hold of it is what [`super::head`] turns into a head. A record
//! carries no partition name, no secret name and no principal: the partition is its opaque tag, the key is a 16-byte
//! `key_id`, and the writer is a public key (a per-partition writer key, see [`super::writer`]).
//!
//! ```text
//! signed      = "benixos-d1 v4 cas record\0" || tag(16) || key_id(16) || u64be rev || u64be epoch || u64be wseq
//!               || u8 n || parents[n](32 each) || target_block_hash(32) || writer_pub(32)
//! signature   = Ed25519(writer key, signed)                          (verified with verify_strict)
//! wire        = signed without the domain || signature(64)            = 185 + 32 n bytes (at most 697)
//! record_hash = BLAKE3("benixos-d1 v4 cas record hash\0" || wire)    (a plain hash with its own domain)
//! ```
//!
//! The signing domain and the hash domain differ, and the hash covers the signature, so the identity a parent names is
//! the identity of the exact bytes. Every field is fixed-width except `parents`, which `n` prefixes, so the encoding
//! needs no length prefixes.
//!
//! ## What a record must satisfy to parse
//! * `n <= 16`, and `parents` is strictly ascending as raw bytes (no duplicates);
//! * `rev >= 1`, `epoch >= 1`, `wseq >= 1`, and a record with no parents has `rev = 1` and `wseq = 1`;
//! * the wire is exactly `185 + 32 n` bytes: nothing missing, nothing trailing.
//!
//! A record that does not parse is invalid for good. Whether the *values* are consistent with the records it names
//! (`rev = max(parent rev) + 1`, the epoch never below a parent's, the `wseq` chain) can only be decided against those
//! records, and is the head rule's admission check ([`super::head`]).

use super::error::{D1Error, D1Result};
use super::keys::{PartitionTag, PARTITION_TAG_LEN};
use super::writer::WriterKey;
use ed25519_dalek::{Signature, VerifyingKey};
#[cfg(any(test, feature = "test-support"))]
use ed25519_dalek::{Signer, SigningKey};

const CTX_SIGN: &[u8] = b"benixos-d1 v4 cas record\0";
const CTX_HASH: &[u8] = b"benixos-d1 v4 cas record hash\0";

/// Bytes of a `key_id`.
pub const KEY_ID_LEN: usize = 16;
/// The most parents a record names. A merge of more conflicts than this takes more than one record.
pub const MAX_PARENTS: usize = 16;
/// Bytes of a record with no parents in its wire form.
pub const CAS_RECORD_MIN_LEN: usize = 185;
/// Bytes of a record with [`MAX_PARENTS`] parents in its wire form.
pub const CAS_RECORD_MAX_LEN: usize = CAS_RECORD_MIN_LEN + 32 * MAX_PARENTS;

/// Offset of the parent count in the wire form: `tag || key_id || rev || epoch || wseq`.
const COUNT_AT: usize = PARTITION_TAG_LEN + KEY_ID_LEN + 8 + 8 + 8;

/// One signed CAS record. The fields are public so that a record can be built and inspected; nothing about a record is
/// trusted until [`CasUpdate::validate`] and [`CasUpdate::verify`] have passed, which the store does at its door.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasUpdate {
    /// The partition this record is for. A record is only ever admitted to the partition it names.
    pub tag: PartitionTag,
    /// The key within the partition. Keys are independent of each other.
    pub key_id: [u8; KEY_ID_LEN],
    /// `max(rev of parents) + 1`, or 1 with no parents.
    pub rev: u64,
    /// The epoch the value's block was sealed at. It equals the block header's epoch and never falls below a parent's.
    pub epoch: u64,
    /// This writer's sequence number on this key: 1 with no parent by the same writer, else one more than the writer's
    /// parent record's.
    pub wseq: u64,
    /// The records this one was made on top of, strictly ascending as raw bytes. May be empty (a root).
    pub parents: Vec<[u8; 32]>,
    /// The BLAKE3 content address of the value's block.
    pub target_block_hash: [u8; 32],
    /// The writer's public key, compared as bytes against the writer lists.
    pub writer_pub: [u8; 32],
    pub signature: [u8; 64],
}

fn malformed(why: impl Into<String>) -> D1Error {
    D1Error::MalformedRecord(why.into())
}

impl CasUpdate {
    /// Build and sign a record with a raw Ed25519 key: for this crate's tests and for conformance code, behind the
    /// `test-support` feature. A device signs only through [`super::outbox::Outbox`], which keeps the write counter and the
    /// restore gate; this constructor knows neither. The record must satisfy the parse rules (see the module docs):
    /// `parents` strictly ascending and at most [`MAX_PARENTS`], and the numbers in range.
    #[cfg(any(test, feature = "test-support"))]
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        signer: &SigningKey,
        tag: &PartitionTag,
        key_id: [u8; KEY_ID_LEN],
        rev: u64,
        epoch: u64,
        wseq: u64,
        parents: &[[u8; 32]],
        target_block_hash: [u8; 32],
    ) -> D1Result<CasUpdate> {
        Self::sign_with(
            |m| signer.sign(m).to_bytes(),
            signer.verifying_key().to_bytes(),
            tag,
            key_id,
            rev,
            epoch,
            wseq,
            parents,
            target_block_hash,
        )
    }

    /// As [`CasUpdate::sign`], with a partition [`WriterKey`]: for this crate's tests and for conformance code, behind the
    /// `test-support` feature, for the same reason.
    #[cfg(any(test, feature = "test-support"))]
    #[allow(clippy::too_many_arguments)]
    pub fn sign_as_writer(
        writer: &WriterKey,
        tag: &PartitionTag,
        key_id: [u8; KEY_ID_LEN],
        rev: u64,
        epoch: u64,
        wseq: u64,
        parents: &[[u8; 32]],
        target_block_hash: [u8; 32],
    ) -> D1Result<CasUpdate> {
        Self::sign_record(
            writer,
            tag,
            key_id,
            rev,
            epoch,
            wseq,
            parents,
            target_block_hash,
        )
    }

    /// Sign a record with a partition [`WriterKey`]. Crate-private: the outbox is the one caller on a device.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sign_record(
        writer: &WriterKey,
        tag: &PartitionTag,
        key_id: [u8; KEY_ID_LEN],
        rev: u64,
        epoch: u64,
        wseq: u64,
        parents: &[[u8; 32]],
        target_block_hash: [u8; 32],
    ) -> D1Result<CasUpdate> {
        Self::sign_with(
            |m| writer.sign(m),
            writer.public().to_bytes(),
            tag,
            key_id,
            rev,
            epoch,
            wseq,
            parents,
            target_block_hash,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_with(
        sign: impl FnOnce(&[u8]) -> [u8; 64],
        writer_pub: [u8; 32],
        tag: &PartitionTag,
        key_id: [u8; KEY_ID_LEN],
        rev: u64,
        epoch: u64,
        wseq: u64,
        parents: &[[u8; 32]],
        target_block_hash: [u8; 32],
    ) -> D1Result<CasUpdate> {
        let mut u = CasUpdate {
            tag: *tag,
            key_id,
            rev,
            epoch,
            wseq,
            parents: parents.to_vec(),
            target_block_hash,
            writer_pub,
            signature: [0u8; 64],
        };
        u.validate()?;
        u.signature = sign(&u.signing_bytes());
        Ok(u)
    }

    /// The parse rules, applied to a record held in memory: at most [`MAX_PARENTS`] parents in strictly ascending order,
    /// `rev`, `epoch` and `wseq` at least 1, and a root has `rev = 1` and `wseq = 1`.
    pub fn validate(&self) -> D1Result<()> {
        if self.parents.len() > MAX_PARENTS {
            return Err(malformed(format!(
                "{} parents exceeds the limit of {MAX_PARENTS}",
                self.parents.len()
            )));
        }
        if !self.parents.windows(2).all(|w| w[0] < w[1]) {
            return Err(malformed("parents are not strictly ascending"));
        }
        if self.rev == 0 || self.epoch == 0 || self.wseq == 0 {
            return Err(malformed("rev, epoch and wseq start at 1"));
        }
        if self.parents.is_empty() && (self.rev != 1 || self.wseq != 1) {
            return Err(malformed("a record with no parents has rev 1 and wseq 1"));
        }
        Ok(())
    }

    /// Everything after the domain that the signature covers, except the signature: the wire form without its last 64
    /// bytes.
    fn body(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(CAS_RECORD_MIN_LEN - 64 + 32 * self.parents.len());
        b.extend_from_slice(self.tag.as_bytes());
        b.extend_from_slice(&self.key_id);
        b.extend_from_slice(&self.rev.to_be_bytes());
        b.extend_from_slice(&self.epoch.to_be_bytes());
        b.extend_from_slice(&self.wseq.to_be_bytes());
        // The count is a single byte on the wire. A record in memory can hold more parents than that, and then it fails
        // `validate`; the count is saturated so that building its bytes cannot wrap into something that parses.
        b.push(u8::try_from(self.parents.len()).unwrap_or(u8::MAX));
        for p in &self.parents {
            b.extend_from_slice(p);
        }
        b.extend_from_slice(&self.target_block_hash);
        b.extend_from_slice(&self.writer_pub);
        b
    }

    /// The domain-separated bytes the writer signs.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = CTX_SIGN.to_vec();
        out.extend_from_slice(&self.body());
        out
    }

    /// The wire form: `185 + 32 n` bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.body();
        out.extend_from_slice(&self.signature);
        out
    }

    /// Strict parse of the wire form: the exact length for the stated parent count, no trailing bytes, and every rule in
    /// the module docs. Parsing proves nothing about authenticity; call [`CasUpdate::verify`].
    pub fn from_bytes(bytes: &[u8]) -> D1Result<CasUpdate> {
        if bytes.len() < CAS_RECORD_MIN_LEN {
            return Err(malformed(format!(
                "{} bytes is shorter than the smallest record ({CAS_RECORD_MIN_LEN})",
                bytes.len()
            )));
        }
        let n = usize::from(bytes[COUNT_AT]);
        if n > MAX_PARENTS {
            return Err(malformed(format!(
                "{n} parents exceeds the limit of {MAX_PARENTS}"
            )));
        }
        if bytes.len() != CAS_RECORD_MIN_LEN + 32 * n {
            return Err(malformed(format!(
                "{} bytes where {} parents need {}",
                bytes.len(),
                n,
                CAS_RECORD_MIN_LEN + 32 * n
            )));
        }
        let word = |at: usize| u64::from_be_bytes(bytes[at..at + 8].try_into().expect("8 bytes"));
        let mut at = PARTITION_TAG_LEN + KEY_ID_LEN;
        let (rev, epoch, wseq) = (word(at), word(at + 8), word(at + 16));
        at = COUNT_AT + 1;
        let mut parents = Vec::with_capacity(n);
        for _ in 0..n {
            parents.push(bytes[at..at + 32].try_into().expect("32 bytes"));
            at += 32;
        }
        let u = CasUpdate {
            tag: PartitionTag::from_bytes(bytes[..PARTITION_TAG_LEN].try_into().expect("16 bytes")),
            key_id: bytes[PARTITION_TAG_LEN..PARTITION_TAG_LEN + KEY_ID_LEN]
                .try_into()
                .expect("16 bytes"),
            rev,
            epoch,
            wseq,
            parents,
            target_block_hash: bytes[at..at + 32].try_into().expect("32 bytes"),
            writer_pub: bytes[at + 32..at + 64].try_into().expect("32 bytes"),
            signature: bytes[at + 64..at + 128].try_into().expect("64 bytes"),
        };
        u.validate()?;
        Ok(u)
    }

    /// The identity of this record: what a child's `parents` names, and the final tie-break between candidates (ordered
    /// as raw bytes). It covers the signature, so two signatures over the same content are two records.
    pub fn record_hash(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(CTX_HASH);
        h.update(&self.to_bytes());
        *h.finalize().as_bytes()
    }

    /// Check the signature with `verify_strict` (which refuses a non-canonical `S` and a small-order key or `R`) against
    /// `writer_pub`. The key is decompressed only here; whether the writer is listed is decided on the key's bytes.
    pub fn verify(&self) -> D1Result<()> {
        let vk = VerifyingKey::from_bytes(&self.writer_pub).map_err(|_| D1Error::BadSignature)?;
        vk.verify_strict(
            &self.signing_bytes(),
            &Signature::from_bytes(&self.signature),
        )
        .map_err(|_| D1Error::BadSignature)
    }
}
