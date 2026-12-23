//! The steward-signed list of writer keys for one partition at one epoch.
//!
//! A [`WriterList`] names the writer keys that may sign CAS records in one partition at one epoch. It is the whole of the
//! authorisation input to the head rule ([`super::head`]) and, by the epochs it covers, the statement of the partition's
//! floor. It is signed by the steward's signing key, which a certificate ([`super::cert::StewardCert`]) ties to the realm
//! root.
//!
//! ```text
//! signed  = "benixos-d1 v4 writer list\0" || realm_id(32) || tag(16) || u64be epoch
//!           || u8 n (0..=16) || writers[n] (32 each, strictly ascending as raw bytes) || u32be steward_cert_serial
//! sig     = Ed25519(steward signing key, signed)                      (verified with verify_strict)
//! wire    = signed without the domain || sig(64)                       = 125 + 32 n bytes (at most 637)
//! list_id = BLAKE3("benixos-d1 v4 writer list id\0" || wire)           (a name for storage; not an identity)
//! ```
//!
//! * **`n` may be 0.** An empty list is how the last writer of a partition is removed.
//! * **The key bytes are compared, never decompressed.** Whether a key is a usable writer key was decided by the steward
//!   when it listed it.
//! * **One logical list per `(tag, epoch)`, add-only within the epoch.** A replica takes the union of every live list it
//!   holds for an epoch, so a second list for the same epoch can add writers and can never remove one. Removing a writer
//!   is a list for a later epoch that leaves it out.
//! * **Identified by what is signed, once checked.** The same body under a second signature that verifies is the same list;
//!   the store keeps the smaller signature, as the certificate store does, so that what a replica offers does not depend on
//!   arrival order. A list whose certificate is not held cannot be checked, so it is not merged with anything: it is held
//!   under its full wire bytes until the certificate arrives.
//!
//! A list names its certificate by serial. [`WriterList::standing`] says what the facts a replica holds make of it:
//! [`ListStanding::Live`] (counts), [`ListStanding::Void`] (its certificate is revoked or faulted: kept, offered, counts for
//! nothing), [`ListStanding::Pending`] (the certificate is not held yet: kept under its full bytes, counts for nothing, not
//! offered, until it can be checked) or an error (it can never count).

use super::cert::{CertStore, StewardSigner, REALM_ID_LEN};
use super::error::{D1Error, D1Result};
use super::keys::{PartitionTag, PARTITION_TAG_LEN};
use ed25519_dalek::{Signature, VerifyingKey};

const CTX_SIGN: &[u8] = b"benixos-d1 v4 writer list\0";
const CTX_ID: &[u8] = b"benixos-d1 v4 writer list id\0";

/// The most writers one list names. (A replica can hold a union of several lists for an epoch that is larger.)
pub const MAX_LIST_WRITERS: usize = 16;
/// Bytes of a list with no writers in its wire form.
pub const WRITER_LIST_MIN_LEN: usize = REALM_ID_LEN + PARTITION_TAG_LEN + 8 + 1 + 4 + 64;
/// Bytes of a list with [`MAX_LIST_WRITERS`] writers in its wire form.
pub const WRITER_LIST_MAX_LEN: usize = WRITER_LIST_MIN_LEN + 32 * MAX_LIST_WRITERS;

/// Offset of the writer count in the wire form: `realm_id || tag || epoch`.
const COUNT_AT: usize = REALM_ID_LEN + PARTITION_TAG_LEN + 8;

/// What the certificate and revocation facts a replica holds make of a list that is otherwise well formed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListStanding {
    /// Signed under a certificate that is held, not revoked and not faulted: the list counts.
    Live,
    /// Signed (checked) under a certificate that has been revoked or whose serial is faulted. Permanent. The list is kept
    /// and offered to peers, and counts for nothing.
    Void,
    /// The certificate it names is not held, so the signature cannot be checked yet. The list is kept (under its full
    /// bytes) and counts for nothing until the certificate arrives. It is not offered to peers.
    Pending,
}

/// A steward-signed list of the writer keys of one partition at one epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriterList {
    pub realm_id: [u8; REALM_ID_LEN],
    pub tag: PartitionTag,
    /// At least 1.
    pub epoch: u64,
    /// At most [`MAX_LIST_WRITERS`] writer public keys, strictly ascending as raw bytes. May be empty.
    pub writers: Vec<[u8; 32]>,
    /// The serial of the steward certificate whose key signed this list.
    pub steward_cert_serial: u32,
    pub signature: [u8; 64],
}

fn invalid(why: impl Into<String>) -> D1Error {
    D1Error::InvalidWriterList(why.into())
}

impl WriterList {
    /// Sign a list for `(tag, epoch)` in `realm_id` naming `writers`, as the steward. The writers are a set: they are
    /// sorted and de-duplicated, and more than [`MAX_LIST_WRITERS`] of them, or an epoch of 0, is an error. The steward
    /// signs for whatever realm id it is given; a list for another realm is simply never accepted by this one.
    pub fn issue(
        steward: &StewardSigner,
        realm_id: &[u8; REALM_ID_LEN],
        tag: &PartitionTag,
        epoch: u64,
        writers: &[[u8; 32]],
    ) -> D1Result<Self> {
        let mut writers = writers.to_vec();
        writers.sort_unstable();
        writers.dedup();
        let mut list = WriterList {
            realm_id: *realm_id,
            tag: *tag,
            epoch,
            writers,
            steward_cert_serial: steward.cert_serial(),
            signature: [0u8; 64],
        };
        list.validate(MAX_LIST_WRITERS)?;
        list.signature = steward.sign(&list.signing_bytes());
        Ok(list)
    }

    /// The parse rules, applied to a list held in memory: an epoch of at least 1, at most `max_writers` writers (never
    /// more than [`MAX_LIST_WRITERS`]) in strictly ascending order.
    pub fn validate(&self, max_writers: usize) -> D1Result<()> {
        if self.epoch == 0 {
            return Err(invalid("epoch 0 is not an epoch"));
        }
        if self.writers.len() > max_writers.min(MAX_LIST_WRITERS) {
            return Err(invalid(format!(
                "{} writers exceeds the limit of {}",
                self.writers.len(),
                max_writers.min(MAX_LIST_WRITERS)
            )));
        }
        if !self.writers.windows(2).all(|w| w[0] < w[1]) {
            return Err(invalid("writers are not strictly ascending"));
        }
        Ok(())
    }

    fn body(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(WRITER_LIST_MIN_LEN - 64 + 32 * self.writers.len());
        b.extend_from_slice(&self.realm_id);
        b.extend_from_slice(self.tag.as_bytes());
        b.extend_from_slice(&self.epoch.to_be_bytes());
        // A single byte on the wire; a list in memory with more writers than that fails `validate`. Saturated so that
        // building its bytes cannot wrap into something that parses.
        b.push(u8::try_from(self.writers.len()).unwrap_or(u8::MAX));
        for w in &self.writers {
            b.extend_from_slice(w);
        }
        b.extend_from_slice(&self.steward_cert_serial.to_be_bytes());
        b
    }

    /// The domain-separated bytes the steward signs.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = CTX_SIGN.to_vec();
        out.extend_from_slice(&self.body());
        out
    }

    /// What the list is identified by: everything the signature covers, not the signature. Two lists with the same body
    /// are the same list.
    pub(crate) fn identity(&self) -> Vec<u8> {
        self.body()
    }

    /// The wire form: `125 + 32 n` bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.body();
        out.extend_from_slice(&self.signature);
        out
    }

    /// Strict parse of the wire form: the exact length for the stated writer count, no trailing bytes, and every rule in
    /// [`WriterList::validate`]. Parsing proves nothing about authenticity; call [`WriterList::standing`].
    pub fn from_bytes(bytes: &[u8]) -> D1Result<Self> {
        if bytes.len() < WRITER_LIST_MIN_LEN {
            return Err(invalid(format!(
                "{} bytes is shorter than the smallest list ({WRITER_LIST_MIN_LEN})",
                bytes.len()
            )));
        }
        let n = usize::from(bytes[COUNT_AT]);
        if n > MAX_LIST_WRITERS {
            return Err(invalid(format!(
                "{n} writers exceeds the limit of {MAX_LIST_WRITERS}"
            )));
        }
        if bytes.len() != WRITER_LIST_MIN_LEN + 32 * n {
            return Err(invalid(format!(
                "{} bytes where {} writers need {}",
                bytes.len(),
                n,
                WRITER_LIST_MIN_LEN + 32 * n
            )));
        }
        let mut writers = Vec::with_capacity(n);
        let mut at = COUNT_AT + 1;
        for _ in 0..n {
            writers.push(bytes[at..at + 32].try_into().expect("32 bytes"));
            at += 32;
        }
        let list = WriterList {
            realm_id: bytes[..REALM_ID_LEN].try_into().expect("32 bytes"),
            tag: PartitionTag::from_bytes(
                bytes[REALM_ID_LEN..REALM_ID_LEN + PARTITION_TAG_LEN]
                    .try_into()
                    .expect("16 bytes"),
            ),
            epoch: u64::from_be_bytes(
                bytes[REALM_ID_LEN + PARTITION_TAG_LEN..COUNT_AT]
                    .try_into()
                    .expect("8 bytes"),
            ),
            writers,
            steward_cert_serial: u32::from_be_bytes(bytes[at..at + 4].try_into().expect("4 bytes")),
            signature: bytes[at + 4..at + 68].try_into().expect("64 bytes"),
        };
        list.validate(MAX_LIST_WRITERS)?;
        Ok(list)
    }

    /// A name for storing the list under. It hashes the whole wire form, signature included, so it is not an identity:
    /// the same body under a second signature has another `list_id`.
    pub fn list_id(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(CTX_ID);
        h.update(&self.to_bytes());
        *h.finalize().as_bytes()
    }

    /// Check the signature with `verify_strict` against one steward signing key.
    pub fn verify_with(&self, key: &VerifyingKey) -> D1Result<()> {
        key.verify_strict(
            &self.signing_bytes(),
            &Signature::from_bytes(&self.signature),
        )
        .map_err(|_| D1Error::BadSignature)
    }

    /// What `certs` make of this list for the partition labelled `tag`, allowing at most `max_writers` writers in it.
    ///
    /// An error means the list can never count, whatever else arrives: the realm or tag is not this one, it does not
    /// parse (epoch 0, too many writers, writers out of order), or its signature fails under every certificate held for
    /// its serial. Otherwise the answer is a pure function of the certificates and revocations held: the list is
    /// [`ListStanding::Pending`] while no certificate for its serial is held, [`ListStanding::Void`] once the serial is
    /// revoked or faulted, and [`ListStanding::Live`] otherwise.
    pub fn standing(
        &self,
        certs: &CertStore,
        tag: &PartitionTag,
        max_writers: usize,
    ) -> D1Result<ListStanding> {
        self.validate(max_writers)?;
        if self.realm_id != certs.root().realm_id() {
            return Err(invalid("the list is for another realm"));
        }
        if self.tag != *tag {
            return Err(invalid("the list is for another partition"));
        }
        let serial = self.steward_cert_serial;
        let mut held = false;
        let mut verified = false;
        for cert in certs.certificates_for(serial) {
            held = true;
            // A certificate in the store has been checked: its signing key is a canonical, full-order key.
            if let Ok(key) = VerifyingKey::from_bytes(&cert.steward_sign_pub) {
                verified |= self.verify_with(&key).is_ok();
            }
        }
        if !held {
            return Ok(ListStanding::Pending);
        }
        if !verified {
            return Err(D1Error::BadSignature);
        }
        Ok(if certs.is_void(serial) {
            ListStanding::Void
        } else {
            ListStanding::Live
        })
    }
}
