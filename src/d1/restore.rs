//! Restoring a device from a backup: the steward gives it a new writer generation, bound to a nonce the device issued.
//!
//! A backup of a device ([`super::device::DeviceSecrets`]) is older than the device was when it was lost: the device may have
//! used writer generations, and signed `wseq`s under them, after the backup was made. A restored device that wrote with the
//! key of a generation it has already used would sign a `wseq` twice (a fork the rule bans for). What proves a generation is
//! unused is not anything the restored device holds: the highest generation in its backup is a **local floor**, a necessary
//! check ([`super::device::DeviceSecrets::clears_restore`]) and not a proof, and a grant for a newer epoch that happens to
//! carry a larger generation is not a proof either (the device that was lost held it). The proof is an answer from the steward to
//! this device's own request:
//!
//! ```text
//! request = tag(16) || lp(device_id) || backup_id(16) || nonce(16) || Ed25519(identity key, signed)(64)
//! signed  = "benixos-d1 v4 restore request\0" || realm_id(32) || tag(16) || lp(device_id) || backup_id(16) || nonce(16)
//!
//! grant   = tag(16) || u64be(ledger_seq) || enc(32) || lp(sealed) || u32be(cert_serial) || signature(64)
//! sealed  = HPKE(device seal key; info = "benixos-d1 v4 restore grant\0" || realm_id || tag || seal_pub;
//!                aad = version || tag || ledger_seq)  of   nonce(16) || u32be(gen)
//! signed  = "benixos-d1 v4 restore grant signature\0" || realm_id || version || tag || ledger_seq || enc || lp(sealed)
//!           || u32be(cert_serial)
//! ```
//!
//! * The **device** draws a fresh random `nonce` per partition when it finds itself restored
//!   ([`super::outbox::Outbox::request_restore`]), makes it durable, and signs the request with its identity key. From then
//!   on it does **not write** in that partition: the outbox refuses ([`super::error::D1Error::RestorePending`]) until the
//!   restore is cleared. A newer request replaces the outstanding one.
//! * The **steward** ([`super::partition::PartitionState::issue_restore_grant`]) answers a request only if the realm's
//!   roster lists the signing identity key for the device, the signature verifies, the request is for this partition, the
//!   device is enrolled, and the nonce has not been answered before. The grant carries a generation **above every
//!   generation ever issued to that device in that partition** (and makes it the device's current one), sealed to the
//!   device's seal key together with the nonce, and signed by a steward certificate the device pins.
//! * The **device** clears the restore only on a grant that opens with its own seal key, is signed under a certificate that
//!   counts, carries **the nonce of its own outstanding request** for that partition, and whose generation is above the
//!   local floor ([`super::outbox::Outbox::accept_restore`]). It records the generation, makes it durable, and only then
//!   clears the restore. A grant is used once: the nonce is gone after it.
//!
//! ## What a restore assumes: the original unit is gone
//! A backup carries the unit's seal key, device root and identity key, so **a unit that was lost and is still running**
//! (a device that was found again, or a clone) opens the same grant, derives the same new generation's key, and receives
//! the same epoch grants. Two live units with one identity then fork each other. A restore is for a unit that is gone, not
//! for one that is alive. If the original may be alive, the steward does not restore: it **revokes the device and enrols a
//! fresh one** ([`super::partition::PartitionState::revoke_device`], a new seal key and device root). At the grant, the
//! generation the device had until then is **retired** ([`super::partition::PartitionState::retired_below`]): a
//! registration of it is refused, and the steward removes its key from the writer lists at the next rotation.
//!
//! **Known 0.3 limit: the ledger's rollback.** The ledger is signed by the steward, so an edited file is refused, but a
//! signature cannot show that a file is the *latest*. A steward that holds nothing and is handed an older, validly signed
//! ledger accepts it, and would then answer a request that was answered since, or issue a generation that was issued since.
//! What stands in for it today: the ledger is stored before each grant leaves, and a steward that already holds entries
//! refuses a ledger that lost any. **Planned follow-up:** a monotonic counter kept in the sealed stewardship partition,
//! which the ledger carries and the steward checks against, once that partition has its byte form.
//!
//! **A steward that replaces another, or is rebuilt.** [`super::partition::PartitionState::successor`] issues no restore
//! grant and no generation ([`super::error::D1Error::StewardNotInitialised`]) until it has loaded the ledger the previous
//! steward stored (a planned replacement: [`super::partition::PartitionState::import_restore_ledger`], while both
//! certificates count, then it saves the ledger under its own key), or until the operator says the ledger is lost
//! ([`super::partition::PartitionState::lift_after_compromise`], accepted only after the partition has rotated and every
//! device in the roster was enrolled after that rotation, with a new seal key and device root). Two steward instances that
//! both answered requests are joined with [`super::partition::PartitionState::merge_restore_ledger`] before either issues
//! another grant; the join never lowers anything.
//!
//! **The load rule, and what is not done.** The newest ledger belongs in the sealed stewardship partition (a D-1 CAS key,
//! ordered by the head rule), loaded from there and never from a single local file. This crate does not do that, and it
//! has no data to compare a loaded ledger with: [`super::partition::PartitionState::restore_seq`] is the ledger's own next
//! answer number, and [`super::partition::PartitionState::require_restore_seq_at_least`] refuses grants while it is behind a
//! number the caller says was published, but **nothing publishes that number yet**. A steward rebuilt from nothing trusts the
//! first valid ledger it is given (the gap named above).
//!
//! **Not in this crate: the numbered list for the steward-persistence and roster work.**
//! 1. The roster, the restore ledger and the set of keys ever listed, as one D-1 CAS key (or a small fixed set) in the
//!    sealed stewardship partition, written through the steward's own outbox, so that its own counter and restore gate apply.
//! 2. Store before grant, extended: the grant is returned only after that record is durable locally (done here, through
//!    `persist_ledger`) **and accepted by at least one custodian** (not done); otherwise a local disk loss is a rollback.
//! 3. The rebuild path: sync the stewardship partition from every reachable custodian, require a fresh floor for it (the
//!    reading-side freshness rule), take the head, and refuse to grant while the ledger key has conflicts, joining them with
//!    `merge_restore_ledger` first. A custodian that withholds the newest record still makes a rebuilt steward roll back;
//!    freshness is what refuses it.
//! 4. Publishing `restore_seq` where a rebuilt steward can read it: in the restore grant (a field of D-1's own grant
//!    format) or in the identity ledger. Today the grant carries the identity ledger's `ledger_seq`, which is another counter.
//! 5. After a compromise, even when the ledger is kept in the sealed stewardship partition, it is treated as lost: the old key may have written ledger
//!    records that the successor cannot tell from honest ones. The procedure above (rotate, enrol again, lift) stays.
//! 6. Removing the retired generation's keys from the writer lists at the next rotation, driven from the roster.
//!
//! **Never in a sealed manifest.** No security state is kept in a sealed manifest (see
//! [`crate::PartitionStore::write_sealed_manifest`]): not the roster, not this ledger, not a counter, not the set of keys
//! ever listed, not the install marker. A sealed manifest can be written back to an older value; state whose rollback is a
//! security event belongs in the D-1 CAS, whose stored set only grows, or in the device's protected storage.
//!
//! The steward keeps what it needs to answer each request once and to issue a generation above every one issued
//! ([`super::partition::PartitionState::export_restore_ledger`], signed by the steward's certified key).
//! [`super::partition::PartitionState::issue_restore_grant`] hands the new ledger to a function that must store it, and
//! returns the grant only if that succeeded.

use super::cert::{CertStatus, CertStore, StewardSigner, REALM_ID_LEN};
use super::crypto::{put_lp, random_array, strict_verifying_key, Reader};
use super::error::{D1Error, D1Result};
use super::keys::{PartitionTag, PARTITION_TAG_LEN};
use super::seal::{hpke_open, hpke_seal, DeviceSealKey, DeviceSealPublic};
use ed25519_dalek::{Signature, Signer, SigningKey};

/// Bytes of a restore nonce.
pub const RESTORE_NONCE_LEN: usize = 16;
/// Bytes of a backup id (see [`super::device`]).
pub const BACKUP_ID_LEN: usize = super::device::BACKUP_ID_LEN;
/// The most requests the steward answers for one device in one partition; past it the device is refused.
pub const MAX_RESTORE_REQUESTS: usize = 256;

/// A restore nonce.
pub type RestoreNonce = [u8; RESTORE_NONCE_LEN];

const REQUEST_MAGIC: &[u8] = b"benixos-d1-restore-request-v1\0";
const GRANT_MAGIC: &[u8] = b"benixos-d1-restore-grant-v1\0";
const GRANT_VERSION: u8 = 1;
const CTX_REQUEST: &[u8] = b"benixos-d1 v4 restore request\0";
const CTX_INFO: &[u8] = b"benixos-d1 v4 restore grant\0";
const CTX_SIG: &[u8] = b"benixos-d1 v4 restore grant signature\0";
const SEALED_LEN: usize = RESTORE_NONCE_LEN + 4 + 16;

fn bad(what: &str) -> D1Error {
    D1Error::InvalidRestore(what.to_string())
}

/// A restored device's request for a new writer generation in one partition, signed with its identity key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreRequest {
    pub tag: PartitionTag,
    pub device_id: String,
    pub backup_id: [u8; BACKUP_ID_LEN],
    pub nonce: RestoreNonce,
    pub signature: [u8; 64],
}

impl RestoreRequest {
    fn signing_bytes(
        realm_id: &[u8; REALM_ID_LEN],
        tag: &PartitionTag,
        device_id: &str,
        backup_id: &[u8; BACKUP_ID_LEN],
        nonce: &RestoreNonce,
    ) -> Vec<u8> {
        let mut out = CTX_REQUEST.to_vec();
        out.extend_from_slice(realm_id);
        out.extend_from_slice(tag.as_bytes());
        put_lp(&mut out, device_id.as_bytes());
        out.extend_from_slice(backup_id);
        out.extend_from_slice(nonce);
        out
    }

    /// Sign a request, on the device, with its identity key.
    pub fn sign(
        identity: &SigningKey,
        realm_id: &[u8; REALM_ID_LEN],
        tag: &PartitionTag,
        device_id: &str,
        backup_id: &[u8; BACKUP_ID_LEN],
        nonce: &RestoreNonce,
    ) -> D1Result<Self> {
        super::attest::check_device_id(device_id)?;
        Ok(Self {
            tag: *tag,
            device_id: device_id.to_string(),
            backup_id: *backup_id,
            nonce: *nonce,
            signature: identity
                .sign(&Self::signing_bytes(
                    realm_id, tag, device_id, backup_id, nonce,
                ))
                .to_bytes(),
        })
    }

    /// Check the signature (strictly) against the identity key the realm lists for the device.
    pub fn verify(&self, realm_id: &[u8; REALM_ID_LEN], identity_pub: &[u8; 32]) -> D1Result<()> {
        super::attest::check_device_id(&self.device_id)?;
        strict_verifying_key(identity_pub)?
            .verify_strict(
                &Self::signing_bytes(
                    realm_id,
                    &self.tag,
                    &self.device_id,
                    &self.backup_id,
                    &self.nonce,
                ),
                &Signature::from_bytes(&self.signature),
            )
            .map_err(|_| D1Error::BadSignature)
    }

    /// The wire bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = REQUEST_MAGIC.to_vec();
        out.extend_from_slice(self.tag.as_bytes());
        put_lp(&mut out, self.device_id.as_bytes());
        out.extend_from_slice(&self.backup_id);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.signature);
        out
    }

    /// Strict parse: the exact layout, a device id the realm can enrol, no trailing bytes. Proves nothing about
    /// authenticity; call [`RestoreRequest::verify`].
    pub fn from_bytes(bytes: &[u8]) -> D1Result<Self> {
        let mut r = Reader::new(bytes);
        if r.take(REQUEST_MAGIC.len())? != REQUEST_MAGIC {
            return Err(bad("bad magic"));
        }
        let tag = PartitionTag::from_bytes(r.array::<PARTITION_TAG_LEN>()?);
        let device_id = std::str::from_utf8(r.lp(super::block::MAX_DEVICE_ID_LEN)?)
            .map_err(|_| bad("device id is not UTF-8"))?
            .to_string();
        super::attest::check_device_id(&device_id)?;
        let backup_id = r.array::<BACKUP_ID_LEN>()?;
        let nonce = r.array::<RESTORE_NONCE_LEN>()?;
        let signature = r.array::<64>()?;
        r.finish()?;
        Ok(Self {
            tag,
            device_id,
            backup_id,
            nonce,
            signature,
        })
    }
}

/// What a device learns from a restore grant addressed to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenedRestore {
    pub tag: PartitionTag,
    pub ledger_seq: u64,
    /// The writer generation the steward assigned: above every generation ever issued to the device in the partition.
    pub gen: u32,
    /// The nonce of the request the grant answers.
    pub nonce: RestoreNonce,
}

/// The steward's answer to a [`RestoreRequest`]: a new writer generation sealed to the device with the request's nonce.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreGrant {
    pub tag: PartitionTag,
    pub ledger_seq: u64,
    pub enc: [u8; 32],
    /// `nonce(16) || u32be(gen)` sealed to the device, plus the 16-byte HPKE tag (36 bytes).
    pub sealed: Vec<u8>,
    pub cert_serial: u32,
    pub signature: [u8; 64],
}

fn info(realm_id: &[u8; REALM_ID_LEN], tag: &PartitionTag, to: &DeviceSealPublic) -> Vec<u8> {
    let mut out = CTX_INFO.to_vec();
    out.extend_from_slice(realm_id);
    out.extend_from_slice(tag.as_bytes());
    out.extend_from_slice(to.as_bytes());
    out
}

fn aad(tag: &PartitionTag, ledger_seq: u64) -> Vec<u8> {
    let mut out = vec![GRANT_VERSION];
    out.extend_from_slice(tag.as_bytes());
    out.extend_from_slice(&ledger_seq.to_be_bytes());
    out
}

impl RestoreGrant {
    /// Seal `(nonce, gen)` to the device's seal key and sign the record with `steward`. Not public API: the steward's
    /// roster and counters decide `gen` ([`super::partition::PartitionState::issue_restore_grant`]).
    pub(crate) fn issue(
        steward: &StewardSigner,
        tag: &PartitionTag,
        ledger_seq: u64,
        to: &DeviceSealPublic,
        nonce: &RestoreNonce,
        gen: u32,
    ) -> D1Result<Self> {
        let mut plain = Vec::with_capacity(RESTORE_NONCE_LEN + 4);
        plain.extend_from_slice(nonce);
        plain.extend_from_slice(&gen.to_be_bytes());
        let (enc, sealed) = hpke_seal(
            to,
            &info(&steward.cert().realm_id, tag, to),
            &aad(tag, ledger_seq),
            &plain,
        )?;
        let mut g = Self {
            tag: *tag,
            ledger_seq,
            enc,
            sealed,
            cert_serial: steward.cert_serial(),
            signature: [0u8; 64],
        };
        g.signature = steward.sign(&g.signing_bytes(&steward.cert().realm_id));
        Ok(g)
    }

    fn signing_bytes(&self, realm_id: &[u8; REALM_ID_LEN]) -> Vec<u8> {
        let mut out = CTX_SIG.to_vec();
        out.extend_from_slice(realm_id);
        out.push(GRANT_VERSION);
        out.extend_from_slice(self.tag.as_bytes());
        out.extend_from_slice(&self.ledger_seq.to_be_bytes());
        out.extend_from_slice(&self.enc);
        put_lp(&mut out, &self.sealed);
        out.extend_from_slice(&self.cert_serial.to_be_bytes());
        out
    }

    /// Check that the grant was signed by the key of a certificate `certs` holds that chains to its pinned root and is
    /// neither revoked nor faulted.
    pub fn verify(&self, certs: &CertStore) -> D1Result<()> {
        verify_steward_signature(
            certs,
            self.cert_serial,
            &self.signing_bytes(&certs.root().realm_id()),
            &self.signature,
        )
    }

    /// Verify the signature, then try to open the sealed part with `seal_key`. `Ok(None)`: authentic but not addressed to
    /// this device (or bound to another realm, partition or recipient key). `Err`: not authentic, or malformed.
    pub fn open(
        &self,
        certs: &CertStore,
        seal_key: &DeviceSealKey,
    ) -> D1Result<Option<OpenedRestore>> {
        self.verify(certs)?;
        if self.sealed.len() != SEALED_LEN {
            return Err(bad("sealed part has an impossible length"));
        }
        let Ok(raw) = hpke_open(
            seal_key,
            &self.enc,
            &info(&certs.root().realm_id(), &self.tag, &seal_key.public()),
            &aad(&self.tag, self.ledger_seq),
            &self.sealed,
        ) else {
            return Ok(None);
        };
        let mut r = Reader::new(&raw);
        let nonce = r.array::<RESTORE_NONCE_LEN>()?;
        let gen = r.u32()?;
        r.finish()?;
        Ok(Some(OpenedRestore {
            tag: self.tag,
            ledger_seq: self.ledger_seq,
            gen,
            nonce,
        }))
    }

    /// The wire bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = GRANT_MAGIC.to_vec();
        out.extend_from_slice(self.tag.as_bytes());
        out.extend_from_slice(&self.ledger_seq.to_be_bytes());
        out.extend_from_slice(&self.enc);
        put_lp(&mut out, &self.sealed);
        out.extend_from_slice(&self.cert_serial.to_be_bytes());
        out.extend_from_slice(&self.signature);
        out
    }

    /// Strict parse: the exact layout, a sealed part of the one length, no trailing bytes. Proves nothing about
    /// authenticity; call [`RestoreGrant::open`].
    pub fn from_bytes(bytes: &[u8]) -> D1Result<Self> {
        let mut r = Reader::new(bytes);
        if r.take(GRANT_MAGIC.len())? != GRANT_MAGIC {
            return Err(bad("bad magic"));
        }
        let tag = PartitionTag::from_bytes(r.array::<PARTITION_TAG_LEN>()?);
        let ledger_seq = r.u64()?;
        let enc = r.array::<32>()?;
        let sealed = r.lp(SEALED_LEN)?.to_vec();
        if sealed.len() != SEALED_LEN {
            return Err(bad("sealed part has an impossible length"));
        }
        let cert_serial = r.u32()?;
        let signature = r.array::<64>()?;
        r.finish()?;
        Ok(Self {
            tag,
            ledger_seq,
            enc,
            sealed,
            cert_serial,
            signature,
        })
    }
}

/// Check `signature` over `message` under the key of the certificate `serial` that `certs` holds, chains to its pinned root
/// and is neither revoked nor faulted.
pub(crate) fn verify_steward_signature(
    certs: &CertStore,
    serial: u32,
    message: &[u8],
    signature: &[u8; 64],
) -> D1Result<()> {
    let key = match certs.status(serial) {
        CertStatus::Unknown => return Err(D1Error::UnknownCertificate(serial)),
        CertStatus::Revoked => return Err(D1Error::RevokedCertificate(serial)),
        CertStatus::Faulted => return Err(D1Error::FaultedCertificate(serial)),
        CertStatus::Live(_) => certs
            .live_signing_key(serial)
            .ok_or(D1Error::UnknownCertificate(serial))?,
    };
    key.verify_strict(message, &Signature::from_bytes(signature))
        .map_err(|_| D1Error::BadSignature)
}

/// A fresh random nonce for a restore request.
pub(crate) fn fresh_nonce() -> D1Result<RestoreNonce> {
    random_array::<RESTORE_NONCE_LEN>()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::d1::cert::{RealmRoot, StewardCert};
    use crate::d1::keys::random_bytes32;

    struct Setup {
        steward: StewardSigner,
        certs: CertStore,
        realm_id: [u8; REALM_ID_LEN],
        device: DeviceSealKey,
    }

    fn setup() -> Setup {
        let root = SigningKey::from_bytes(&random_bytes32().unwrap());
        let realm_id = RealmRoot::new_realm_id().unwrap();
        let key = SigningKey::from_bytes(&random_bytes32().unwrap());
        let seal = DeviceSealKey::generate().unwrap().public();
        let cert = StewardCert::issue(&root, &realm_id, 1, &key.verifying_key(), &seal).unwrap();
        let steward = StewardSigner::new(key, cert).unwrap();
        let mut certs = CertStore::new(RealmRoot::new(&root.verifying_key(), realm_id).unwrap());
        certs.add_certificate(steward.cert()).unwrap();
        Setup {
            steward,
            certs,
            realm_id,
            device: DeviceSealKey::generate().unwrap(),
        }
    }

    fn tag(n: u8) -> PartitionTag {
        PartitionTag::from_bytes([n; PARTITION_TAG_LEN])
    }

    /// A grant changed by `edit` and signed again by the steward, so that only what the sealed part is bound to can refuse it.
    fn resigned(s: &Setup, g: &RestoreGrant, edit: impl FnOnce(&mut RestoreGrant)) -> RestoreGrant {
        let mut g = g.clone();
        edit(&mut g);
        g.signature = s.steward.sign(&g.signing_bytes(&s.realm_id));
        g
    }

    #[test]
    fn the_sealed_part_is_bound_to_the_partition_the_ledger_position_and_the_recipient() {
        let s = setup();
        let nonce = [4u8; RESTORE_NONCE_LEN];
        let g = RestoreGrant::issue(&s.steward, &tag(1), 7, &s.device.public(), &nonce, 3).unwrap();
        let opened = g.open(&s.certs, &s.device).unwrap().unwrap();
        assert_eq!((opened.gen, opened.nonce, opened.ledger_seq), (3, nonce, 7));
        // Carried to another partition or ledger position, under a valid signature, it no longer opens.
        let moved = resigned(&s, &g, |g| g.tag = tag(2));
        assert!(moved.open(&s.certs, &s.device).unwrap().is_none());
        let later = resigned(&s, &g, |g| g.ledger_seq = 8);
        assert!(later.open(&s.certs, &s.device).unwrap().is_none());
        // A sealed part of another length is malformed, not merely someone else's.
        let short = resigned(&s, &g, |g| g.sealed.truncate(SEALED_LEN - 1));
        assert!(matches!(
            short.open(&s.certs, &s.device),
            Err(D1Error::InvalidRestore(_))
        ));
    }

    #[test]
    fn the_sealed_part_is_bound_to_the_realm_by_the_info_string() {
        let s = setup();
        let to = s.device.public();
        // The layout: the domain string, the realm id, the tag and the recipient's seal public key.
        let mut expected = b"benixos-d1 v4 restore grant\0".to_vec();
        expected.extend_from_slice(&s.realm_id);
        expected.extend_from_slice(tag(1).as_bytes());
        expected.extend_from_slice(to.as_bytes());
        assert_eq!(info(&s.realm_id, &tag(1), &to), expected);
        // A grant whose sealed part was made for another realm, under the steward's valid signature, does not open.
        let nonce = [4u8; RESTORE_NONCE_LEN];
        let g = RestoreGrant::issue(&s.steward, &tag(1), 7, &to, &nonce, 3).unwrap();
        let mut plain = nonce.to_vec();
        plain.extend_from_slice(&3u32.to_be_bytes());
        let mut other_realm = s.realm_id;
        other_realm[0] ^= 1;
        let (enc, sealed) = hpke_seal(
            &to,
            &info(&other_realm, &tag(1), &to),
            &aad(&tag(1), 7),
            &plain,
        )
        .unwrap();
        let foreign = resigned(&s, &g, |g| {
            g.enc = enc;
            g.sealed = sealed;
        });
        assert!(foreign.open(&s.certs, &s.device).unwrap().is_none());
        assert!(g.open(&s.certs, &s.device).unwrap().is_some());
    }
}
