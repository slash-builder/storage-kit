//! Epoch grants (format 2): how the steward hands a per-partition epoch key to a device, and the device's keyring.
//!
//! The steward is the only holder of `K_realm`. To let a device read or write `(tag, epoch)` it HPKE-seals that `K_epoch`
//! to the device's X25519 public key ([`super::seal`]) and signs the result with its certified key
//! ([`super::cert`]). A device therefore holds exactly the epoch keys it was granted, and **nothing it holds can derive
//! another one**: `K_epoch` is a one-way KDF output, and `K_realm` never reaches a device.
//!
//! ```text
//! magic "benixos-d1-grant-v2\0" || version 2 || tag(16) || u64be(epoch) || u64be(ledger_seq) || enc(32)
//!   || lp(sealed) || u32be(cert_serial) || signature(64)
//!
//! sealed    = HPKE(mode_base, suite 0x01) of   K_epoch(32) || u32be(name_len) || name zero-padded to 128 bytes
//!                                                || u32be(gen)                                  (168 bytes, 184 sealed)
//! info      = "benixos-d1 v4 epoch grant\0" || realm_id(32) || tag(16) || u64be(epoch) || recipient_seal_pub(32)
//! aad       = version(1) || tag(16) || u64be(epoch) || u64be(ledger_seq)
//! signature = Ed25519(steward_key, "benixos-d1 v4 epoch grant signature\0" || realm_id(32) || version || tag
//!                                    || u64be(epoch) || u64be(ledger_seq) || enc || lp(sealed) || u32be(cert_serial))
//! ```
//!
//! * **Anonymous recipient.** A grant names no device. A device tries the grants stored for an epoch and keeps the ones
//!   that open; one that does not open is simply not addressed to it, and is never an error. The work is bounded twice
//!   ([`DeviceKeyring::accept_all`]), separately for each `(partition tag, epoch)` the batch names: more than
//!   [`MAX_CANDIDATE_GRANTS`] grants for one of them refuses the batch whole, and at most [`MAX_AUTHENTIC_GRANTS`] grants
//!   whose signature verified are considered for each, newest first. The partition name travels inside the sealed part, so only a device that was granted a tag learns which
//!   name it stands for. The name is zero-padded to [`MAX_PARTITION_LEN`] bytes inside the plaintext, so every grant has
//!   the same sealed length whatever the name's length, and the padding must be all zeros (anything else is refused).
//!   `gen` is the writer generation the steward assigned that device for that partition.
//! * **Signed.** `mode_base` HPKE does not authenticate the sender, so the signature is what ties a grant to the steward:
//!   a device keeps a key only from a grant signed by a steward key that the pinned realm root certified. The grant names
//!   that certificate by `cert_serial` (the realm is the one the keyring pinned); the certificate itself is a realm-wide
//!   fact the keyring holds ([`super::cert::CertStore`]). The signature covers every other field, the serial included,
//!   and the realm id (which is not on the wire: it is the realm the verifier's [`super::cert::CertStore`] is pinned to),
//!   and is verified before the HPKE open.
//! * **No clock.** Nothing here reads or is given a time. A grant counts while its certificate is held, chains to the
//!   root, and is neither revoked nor faulted; it stays valid after a later certificate supersedes that one. A grant
//!   naming a certificate the keyring does not hold yet waits ([`GrantOutcome::AwaitingCertificate`]), and one naming a
//!   revoked or faulted serial is refused. A revocation (or a fault) also drops every key the keyring holds only under
//!   that serial ([`DeviceKeyring::apply_revocation`]).
//! * **Bound.** The HPKE `info` and `aad` bind the realm, tag, epoch and the recipient's own public key (and the
//!   ledger sequence), so a grant cannot be replayed as a grant for another realm, partition, epoch or device even by
//!   someone who could re-sign it.
//! * Replaying an old grant is harmless: a grant for `(tag, epoch)` always carries the same key, and a keyring that holds
//!   it again changes nothing. A grant that says something different about a slot a counting grant already describes (a
//!   different key, or another name for the tag, or another tag for the name) is not believed over it, and does not
//!   displace it either: neither counts until all but one of them stop counting ([`DeviceKeyring`]).

use super::block::{D1Block, MAX_DEVICES, MAX_PARTITION_LEN};
use super::cert::{
    CertAdded, CertStatus, CertStore, RealmRoot, SharedCertStore, StewardCert,
    StewardCertRevocation, StewardSigner, REALM_ID_LEN,
};
use super::crypto::{put_lp, Reader};
use super::error::{D1Error, D1Result};
use super::keys::{KEpoch, PartitionTag, PARTITION_TAG_LEN};
use super::partition::PartitionKind;
use super::seal::{hpke_open, hpke_seal, DeviceSealKey, DeviceSealPublic};
use ed25519_dalek::{Signature, VerifyingKey};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::{Zeroize, Zeroizing};

/// Grant record version.
pub const GRANT_VERSION: u8 = 2;
const MAGIC: &[u8] = b"benixos-d1-grant-v2\0";
const CTX_INFO: &[u8] = b"benixos-d1 v4 epoch grant\0";
const CTX_SIG: &[u8] = b"benixos-d1 v4 epoch grant signature\0";
/// `K_epoch(32) || u32be(name_len) || name padded to 128 bytes || u32be(gen)`: the same length for every name.
const PLAINTEXT_LEN: usize = 32 + 4 + MAX_PARTITION_LEN + 4;
/// The sealed part is that plaintext plus the 16-byte HPKE tag, and has no other length.
const SEALED_LEN: usize = PLAINTEXT_LEN + 16;

/// The most grants for one `(partition tag, epoch)` that one call to [`DeviceKeyring::accept_all`] looks at. A batch with
/// more grants than this for any one `(tag, epoch)` is refused whole, with [`D1Error::TooManyCandidateGrants`], before any
/// of it is tried.
pub const MAX_CANDIDATE_GRANTS: usize = 256;
/// The most grants whose signature verified, for one `(partition tag, epoch)`, that one call to
/// [`DeviceKeyring::accept_all`] considers (tries to open). A roster holds at most [`MAX_DEVICES`] devices, so a rotation
/// emits no more than this.
pub const MAX_AUTHENTIC_GRANTS: usize = MAX_DEVICES;

/// The steward's record giving one device (anonymously) one `K_epoch`. Public fields are for transport and inspection;
/// trust comes only from [`EpochGrant::open`] (or [`DeviceKeyring::accept`]), which verifies the certificate and the
/// signature before anything else.
///
/// A grant is made by the steward's own path (`PartitionState::grant_epoch`, `rotate`, `revoke_device`). There is no
/// public constructor that takes an arbitrary key and name: the one tests use exists only under the `test-support`
/// feature.
///
/// The doc tests below hold the line. The first is a control (it compiles with the crate's public API alone); the other
/// two are the same program with a call that must not compile, and are only built when the feature is off.
///
/// ```
/// use storage_kit::d1::{DeviceSealPublic, EpochGrant, GrantSpec, KEpoch, StewardSigner};
/// fn control(bytes: &[u8]) -> bool {
///     EpochGrant::from_canonical_bytes(bytes).is_ok()
/// }
/// # let _ = control;
/// # fn unused(_: &StewardSigner, _: &GrantSpec<'_>, _: &DeviceSealPublic, _: &KEpoch) {}
/// ```
#[cfg_attr(
    not(feature = "test-support"),
    doc = "
```compile_fail,E0624
use storage_kit::d1::{DeviceSealPublic, EpochGrant, GrantSpec, KEpoch, StewardSigner};
fn issue(s: &StewardSigner, spec: &GrantSpec<'_>, to: &DeviceSealPublic, k: &KEpoch) {
    let _ = EpochGrant::issue(s, spec, to, k);
}
```

```compile_fail,E0599
use storage_kit::d1::{DeviceSealPublic, EpochGrant, GrantSpec, KEpoch, StewardSigner};
fn issue(s: &StewardSigner, spec: &GrantSpec<'_>, to: &DeviceSealPublic, k: &KEpoch) {
    let _ = EpochGrant::issue_for_tests(s, spec, to, k);
}
```
"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochGrant {
    /// The opaque label of the partition the key is for.
    pub tag: PartitionTag,
    pub epoch_id: u64,
    /// The ledger sequence under which the steward issued this grant.
    pub ledger_seq: u64,
    /// HPKE encapsulated key.
    pub enc: [u8; 32],
    /// `K_epoch || u32be(name_len) || name padded to 128 bytes || u32be(gen)` sealed to the device, plus the 16-byte tag
    /// (always 184 bytes).
    pub sealed: Vec<u8>,
    /// The serial of the steward certificate that vouches for the signing key (see [`super::cert::CertStore`]).
    pub cert_serial: u32,
    /// Steward Ed25519 signature over the domain tag and every field above.
    pub signature: [u8; 64],
}

/// What a device learns from a grant addressed to it.
#[derive(Debug)]
pub struct OpenedGrant {
    pub tag: PartitionTag,
    pub epoch_id: u64,
    pub ledger_seq: u64,
    /// The canonical partition id (for example `person:person_a/private`) the tag stands for.
    pub partition: String,
    /// The writer generation the steward assigned this device for the partition.
    pub gen: u32,
    pub key: KEpoch,
}

fn hpke_info(
    realm_id: &[u8; REALM_ID_LEN],
    tag: &PartitionTag,
    epoch_id: u64,
    recipient: &DeviceSealPublic,
) -> Vec<u8> {
    let mut info = CTX_INFO.to_vec();
    info.extend_from_slice(realm_id);
    info.extend_from_slice(tag.as_bytes());
    info.extend_from_slice(&epoch_id.to_be_bytes());
    info.extend_from_slice(recipient.as_bytes());
    info
}

fn hpke_aad(tag: &PartitionTag, epoch_id: u64, ledger_seq: u64) -> Vec<u8> {
    let mut aad = vec![GRANT_VERSION];
    aad.extend_from_slice(tag.as_bytes());
    aad.extend_from_slice(&epoch_id.to_be_bytes());
    aad.extend_from_slice(&ledger_seq.to_be_bytes());
    aad
}

/// `K_epoch || u32be(name_len) || name zero-padded to 128 bytes || u32be(gen)`. A name longer than 128 bytes is refused.
fn sealed_plaintext(k_epoch: &KEpoch, partition: &str, gen: u32) -> D1Result<Zeroizing<Vec<u8>>> {
    let name = partition.as_bytes();
    if name.len() > MAX_PARTITION_LEN {
        return Err(D1Error::InvalidPartition(format!(
            "a partition id is at most {MAX_PARTITION_LEN} bytes"
        )));
    }
    let mut pt = Zeroizing::new(Vec::with_capacity(PLAINTEXT_LEN));
    pt.extend_from_slice(k_epoch.as_bytes());
    pt.extend_from_slice(&(name.len() as u32).to_be_bytes());
    pt.extend_from_slice(name);
    pt.resize(32 + 4 + MAX_PARTITION_LEN, 0);
    pt.extend_from_slice(&gen.to_be_bytes());
    debug_assert_eq!(pt.len(), PLAINTEXT_LEN);
    Ok(pt)
}

fn bad(what: &str) -> D1Error {
    D1Error::InvalidGrant(what.to_string())
}

/// The HPKE seal as a closure over `(recipient, info, aad, plaintext)`, so a test can supply a fixed ephemeral key.
type Sealer<'a> =
    dyn FnMut(&DeviceSealPublic, &[u8], &[u8], &[u8]) -> D1Result<([u8; 32], Vec<u8>)> + 'a;

/// The fields of a grant the steward chooses. `partition` is the canonical id the tag stands for; it travels sealed.
#[derive(Clone, Debug)]
pub struct GrantSpec<'a> {
    pub tag: PartitionTag,
    pub partition: &'a str,
    pub epoch_id: u64,
    /// The ledger sequence under which the grant is issued.
    pub ledger_seq: u64,
    /// The writer generation assigned to the recipient for this partition.
    pub gen: u32,
}

impl EpochGrant {
    /// Seal `k_epoch` (the key for `spec.tag` at `spec.epoch_id`) to `to` and sign the record with `steward`. Fails,
    /// producing nothing, if `spec.partition` is not a canonical partition id or `to` is not a usable X25519 public key
    /// (for example all-zero).
    ///
    /// Not public API: it seals any key under any `(tag, name)` pair to any recipient, with no roster and no check that
    /// the tag belongs to the name. The crate issues grants through `PartitionState::grant_epoch` and the rotation
    /// methods, which do those checks; tests and conformance code that need to build a grant by hand use
    /// [`EpochGrant::issue_for_tests`] (the `test-support` feature).
    pub(crate) fn issue(
        steward: &StewardSigner,
        spec: &GrantSpec<'_>,
        to: &DeviceSealPublic,
        k_epoch: &KEpoch,
    ) -> D1Result<EpochGrant> {
        Self::issue_with(steward, spec, to, k_epoch, &mut hpke_seal)
    }

    /// `EpochGrant::issue` with the HPKE seal supplied, so a test can pin the ephemeral key.
    fn issue_with(
        steward: &StewardSigner,
        spec: &GrantSpec<'_>,
        to: &DeviceSealPublic,
        k_epoch: &KEpoch,
        seal: &mut Sealer<'_>,
    ) -> D1Result<EpochGrant> {
        // Only a canonical partition id is ever sealed into a grant (`parse` accepts nothing else).
        PartitionKind::parse(spec.partition)?;
        let info = hpke_info(&steward.cert().realm_id, &spec.tag, spec.epoch_id, to);
        let (enc, sealed) = seal(
            to,
            &info,
            &hpke_aad(&spec.tag, spec.epoch_id, spec.ledger_seq),
            &sealed_plaintext(k_epoch, spec.partition, spec.gen)?,
        )?;
        let mut g = EpochGrant {
            tag: spec.tag,
            epoch_id: spec.epoch_id,
            ledger_seq: spec.ledger_seq,
            enc,
            sealed,
            cert_serial: steward.cert_serial(),
            signature: [0u8; 64],
        };
        g.signature = steward.sign(&g.signing_bytes(&steward.cert().realm_id));
        Ok(g)
    }

    /// Build and sign a grant by hand, with none of the checks the steward's own issuing path makes: any key, under any
    /// `(tag, partition name)` pair, to any recipient, whether or not that recipient is enrolled.
    ///
    /// For tests and conformance code only. It exists **only** when the `test-support` cargo feature is on (it is not in
    /// the default features), is not part of the crate's stable API, and may change or go away in any release.
    #[cfg(feature = "test-support")]
    pub fn issue_for_tests(
        steward: &StewardSigner,
        spec: &GrantSpec<'_>,
        to: &DeviceSealPublic,
        k_epoch: &KEpoch,
    ) -> D1Result<EpochGrant> {
        Self::issue(steward, spec, to, k_epoch)
    }

    fn signing_bytes(&self, realm_id: &[u8; REALM_ID_LEN]) -> Vec<u8> {
        let mut out = CTX_SIG.to_vec();
        out.extend_from_slice(realm_id);
        out.push(GRANT_VERSION);
        out.extend_from_slice(self.tag.as_bytes());
        out.extend_from_slice(&self.epoch_id.to_be_bytes());
        out.extend_from_slice(&self.ledger_seq.to_be_bytes());
        out.extend_from_slice(&self.enc);
        put_lp(&mut out, &self.sealed);
        out.extend_from_slice(&self.cert_serial.to_be_bytes());
        out
    }

    /// The signing key of the certificate this grant names, if `certs` holds it and it counts.
    fn signing_key<'a>(&self, certs: &'a CertStore) -> D1Result<&'a VerifyingKey> {
        match certs.status(self.cert_serial) {
            CertStatus::Unknown => Err(D1Error::UnknownCertificate(self.cert_serial)),
            CertStatus::Revoked => Err(D1Error::RevokedCertificate(self.cert_serial)),
            CertStatus::Faulted => Err(D1Error::FaultedCertificate(self.cert_serial)),
            CertStatus::Live(_) => certs
                .live_signing_key(self.cert_serial)
                .ok_or(D1Error::UnknownCertificate(self.cert_serial)),
        }
    }

    /// Check that the grant was signed by the key of a certificate `certs` holds, that chains to its pinned root and is
    /// neither revoked nor faulted. Anything else about the grant is untrusted until this passes. A certificate that is
    /// not held is [`D1Error::UnknownCertificate`].
    pub fn verify(&self, certs: &CertStore) -> D1Result<()> {
        #[cfg(test)]
        counters::SIGNATURE_CHECKS.with(|c| c.set(c.get() + 1));
        self.signing_key(certs)?
            .verify_strict(
                &self.signing_bytes(&certs.root().realm_id()),
                &Signature::from_bytes(&self.signature),
            )
            .map_err(|_| D1Error::BadSignature)
    }

    /// Verify the signature (under a certificate `certs` holds), then try to HPKE-open the sealed key with `seal_key`.
    ///
    /// * `Err(..)`: the grant is not authentic (unknown, revoked or faulted certificate, or a bad signature) or is
    ///   malformed. Say so.
    /// * `Ok(None)`: the grant is authentic but not addressed to this device (or is bound to another realm, tag, epoch or
    ///   recipient key). This is the normal result for most grants a device tries and is not an error.
    /// * `Ok(Some(..))`: the key, the partition name, the writer generation and the ledger sequence.
    pub fn open(
        &self,
        certs: &CertStore,
        seal_key: &DeviceSealKey,
    ) -> D1Result<Option<OpenedGrant>> {
        // Signature first: a grant whose signature does not verify never reaches the HPKE open.
        self.verify(certs)?;
        self.open_verified(certs, seal_key)
    }

    /// [`EpochGrant::open`] for a grant whose signature the caller has just verified against `certs` (a batch verifies
    /// each grant once, to count the authentic ones, and must not pay for it twice).
    fn open_verified(
        &self,
        certs: &CertStore,
        seal_key: &DeviceSealKey,
    ) -> D1Result<Option<OpenedGrant>> {
        if self.sealed.len() != SEALED_LEN {
            return Err(bad("sealed part has an impossible length"));
        }
        let info = hpke_info(
            &certs.root().realm_id(),
            &self.tag,
            self.epoch_id,
            &seal_key.public(),
        );
        #[cfg(test)]
        counters::HPKE_OPENS.with(|c| c.set(c.get() + 1));
        let Ok(raw) = hpke_open(
            seal_key,
            &self.enc,
            &info,
            &hpke_aad(&self.tag, self.epoch_id, self.ledger_seq),
            &self.sealed,
        ) else {
            return Ok(None);
        };
        let mut r = Reader::new(&raw);
        // Copy straight into the key and wipe the temporary: no unzeroized stack copy of K_epoch is left behind.
        let mut arr = r
            .array::<32>()
            .map_err(|_| bad("sealed part is truncated"))?;
        let key = KEpoch::from_bytes(arr);
        arr.zeroize();
        let name_len = r.u32().map_err(|_| bad("sealed part is truncated"))? as usize;
        let field = r
            .take(MAX_PARTITION_LEN)
            .map_err(|_| bad("sealed part is truncated"))?;
        if name_len > MAX_PARTITION_LEN {
            return Err(bad("sealed partition name is longer than the field"));
        }
        let (name, padding) = field.split_at(name_len);
        if padding.iter().any(|&b| b != 0) {
            return Err(bad("sealed partition name padding is not zero"));
        }
        let partition = std::str::from_utf8(name)
            .map_err(|_| bad("sealed partition name is not utf-8"))?
            .to_string();
        let gen = r.u32().map_err(|_| bad("sealed part is truncated"))?;
        r.finish()
            .map_err(|_| bad("sealed part has trailing bytes"))?;
        // A canonical partition id and nothing else (`parse` accepts no other spelling).
        PartitionKind::parse(&partition)?;
        Ok(Some(OpenedGrant {
            tag: self.tag,
            epoch_id: self.epoch_id,
            ledger_seq: self.ledger_seq,
            partition,
            gen,
            key,
        }))
    }

    /// Deterministic wire bytes.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.push(GRANT_VERSION);
        out.extend_from_slice(self.tag.as_bytes());
        out.extend_from_slice(&self.epoch_id.to_be_bytes());
        out.extend_from_slice(&self.ledger_seq.to_be_bytes());
        out.extend_from_slice(&self.enc);
        put_lp(&mut out, &self.sealed);
        out.extend_from_slice(&self.cert_serial.to_be_bytes());
        out.extend_from_slice(&self.signature);
        out
    }

    /// The key grants are ordered by when a steward publishes a batch of them: `BLAKE3` of the canonical bytes. It is a
    /// function of the grant alone, so the position of a grant in a batch says nothing about which device it is for.
    pub fn publication_key(&self) -> [u8; 32] {
        *blake3::hash(&self.to_canonical_bytes()).as_bytes()
    }

    /// Strict parser for untrusted bytes: bounded, well-formed, no trailing data. Accepts format 2 only. Parsing proves
    /// nothing about authenticity; call [`EpochGrant::open`].
    pub fn from_canonical_bytes(bytes: &[u8]) -> D1Result<EpochGrant> {
        let mut r = Reader::new(bytes);
        if r.take(MAGIC.len())? != MAGIC {
            return Err(bad("bad magic"));
        }
        if r.u8()? != GRANT_VERSION {
            return Err(bad("unknown version"));
        }
        let tag = PartitionTag::from_bytes(r.array::<PARTITION_TAG_LEN>()?);
        let epoch_id = r.u64()?;
        let ledger_seq = r.u64()?;
        let enc = r.array::<32>()?;
        let sealed = r.lp(SEALED_LEN)?.to_vec();
        let cert_serial = r.u32()?;
        let signature = r.array::<64>()?;
        r.finish()?;
        if sealed.len() != SEALED_LEN {
            return Err(bad("sealed part has an impossible length"));
        }
        Ok(EpochGrant {
            tag,
            epoch_id,
            ledger_seq,
            enc,
            sealed,
            cert_serial,
            signature,
        })
    }
}

/// Per-thread counts of the expensive steps, so a test can prove how much work a batch costs.
#[cfg(test)]
mod counters {
    use std::cell::Cell;
    thread_local! {
        pub static SIGNATURE_CHECKS: Cell<usize> = const { Cell::new(0) };
        pub static HPKE_OPENS: Cell<usize> = const { Cell::new(0) };
    }
    pub fn reset() {
        SIGNATURE_CHECKS.with(|c| c.set(0));
        HPKE_OPENS.with(|c| c.set(0));
    }
    pub fn get() -> (usize, usize) {
        (SIGNATURE_CHECKS.with(Cell::get), HPKE_OPENS.with(Cell::get))
    }
}

/// What came of offering one grant to a keyring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantOutcome {
    /// The grant was authentic and addressed to this device; its key is now held.
    Accepted,
    /// The grant is authentic but not addressed to this device. Nothing changed.
    NotForThisDevice,
    /// The grant names a certificate serial this keyring does not hold yet, so it cannot be checked. Nothing changed and
    /// nothing is remembered: offer it again after [`DeviceKeyring::add_certificate`] has supplied the certificate.
    AwaitingCertificate,
}

/// The result of offering a batch of grants.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct GrantReport {
    /// Grants addressed to this device and now held.
    pub accepted: usize,
    /// Authentic grants addressed to someone else.
    pub not_for_this_device: usize,
    /// Grants that name a certificate not held yet (not errors: offer them again once it is).
    pub awaiting_certificate: usize,
    /// Grants byte-identical to one already in the batch, which were skipped (a repeat is neither tried nor counted
    /// against [`MAX_AUTHENTIC_GRANTS`]).
    pub duplicates: usize,
    /// Grants never looked at because [`MAX_AUTHENTIC_GRANTS`] authentic grants for their `(tag, epoch)` had already been
    /// considered. The device holds nothing from them; they are not errors.
    pub not_considered: usize,
    /// Grants refused (bad signature, revoked or faulted certificate, malformed, or in conflict with what the keyring
    /// holds).
    pub refused: Vec<D1Error>,
}

/// What [`DeviceKeyring::apply_revocation`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RevocationEffect {
    /// The revocation named a serial that was not revoked before.
    pub newly_revoked: bool,
    /// Epoch keys dropped because every grant that carried them was under a revoked or faulted certificate.
    pub epochs_dropped: usize,
}

/// What holding a grant whose certificate is held came to.
enum Verified {
    Accepted,
    NotForThisDevice,
}

/// What one grant carried for one `(tag, epoch)` slot, under one certificate.
#[derive(Clone, Copy, Debug)]
struct Provenance {
    ledger_seq: u64,
    gen: u32,
}

impl Provenance {
    /// The newer of two: highest ledger sequence, then highest generation.
    fn newer(self, other: Provenance) -> Provenance {
        if (other.ledger_seq, other.gen) > (self.ledger_seq, self.gen) {
            other
        } else {
            self
        }
    }
}

/// The `(partition tag, epoch)` a grant is for.
type SlotKey = (PartitionTag, u64);

/// Why a fact does not count (it is held, and may count again if what it clashes with stops counting).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Clash {
    /// Its partition name is also bound, by another live grant, to another tag.
    Name,
    /// Its tag is also named, by another live grant, as another partition.
    Tag,
    /// Another live grant carries a different key for its `(tag, epoch)`.
    Key,
}

/// One distinct thing an authentic grant addressed to this device said about one `(tag, epoch)` slot: under certificate
/// `serial`, the partition is called `name` and the epoch key is `key`. Grants that say the same thing are one fact, which
/// keeps the newest of them.
struct Fact {
    serial: u32,
    name: String,
    key: KEpoch,
    provenance: Provenance,
    /// Recomputed by [`DeviceKeyring::recompute`]: `None` when the fact counts.
    clash: Option<Clash>,
}

/// The facts held for one `(tag, epoch)` slot.
#[derive(Default)]
struct Slot {
    /// Every distinct fact held whose certificate still counts (at most [`MAX_FACTS_PER_SLOT`]).
    facts: Vec<Fact>,
    /// The highest writer generation any fact that has since stopped counting (its certificate was revoked or faulted)
    /// carried for this slot, if there was one. See [`DeviceKeyring::granted_gen`].
    retired_gen: Option<u32>,
}

impl Slot {
    /// The facts that count: not clashing with another live fact.
    fn counting(&self) -> impl Iterator<Item = &Fact> + '_ {
        self.facts.iter().filter(|f| f.clash.is_none())
    }

    /// The newest counting fact (highest ledger sequence, then generation, then certificate serial: a total order, so the
    /// answer does not depend on the order the facts arrived in).
    fn current(&self) -> Option<&Fact> {
        self.counting()
            .max_by_key(|f| (f.provenance.ledger_seq, f.provenance.gen, f.serial))
    }
}

/// What one device holds: its seal key, the certificates it has been given, and the epoch keys it was granted.
///
/// This is the whole read/write capability of a device. It has no path to `K_realm`, and the only way a key enters it is
/// [`DeviceKeyring::accept`], which requires a steward signature under a certificate that chains to the pinned realm
/// root and is neither revoked nor faulted, and the device's own seal key.
///
/// **What the keyring answers is a function of the facts it holds, not of the order they arrived in.** The facts are the
/// certificates and revocations of its [`CertStore`] and the authentic grants addressed to this device whose certificate
/// counted when they were offered. After every change (a grant, a certificate, a revocation) the answers are recomputed
/// from all of them:
///
/// * a grant counts while its certificate counts (it is neither revoked nor faulted);
/// * a grant that **clashes** with another counting one (the same partition name under two tags, the same tag under two
///   names, or two keys for one `(tag, epoch)`) is kept but does not count, and neither does the one it clashes with: a
///   certified steward key that says two things is not believed in either. The clash is gone, and both sides count again
///   if all but one of them stop counting. [`DeviceKeyring::accept`] reports a clash as an error, whichever grant arrived
///   second, and the first one stops counting as well;
/// * a slot with a clash holds no key, but it still counts toward the write floor
///   ([`DeviceKeyring::latest_epoch_for_tag`]): a device does not write at an older epoch because a newer one is disputed.
///
/// The one thing that is deliberately not forgotten is a writer generation: see [`DeviceKeyring::granted_gen`].
pub struct DeviceKeyring {
    seal_key: DeviceSealKey,
    /// The replica's certificate facts, shared with its partition stores (see [`SharedCertStore`]).
    certs: SharedCertStore,
    /// The realm root `certs` pins (it never changes).
    root: RealmRoot,
    /// The [`CertStore::generation`] the keys and tables below were last brought up to.
    certs_seen: u64,
    slots: BTreeMap<(PartitionTag, u64), Slot>,
    /// Partition name -> tag, from the grants that count. Names are only a convenience for the caller: a block names its
    /// partition by tag alone. Recomputed with every change.
    tags: BTreeMap<String, PartitionTag>,
    /// The highest epoch of each tag that any live grant, clashing or not, names. Recomputed with every change.
    floors: BTreeMap<PartitionTag, u64>,
}

/// The most distinct facts a keyring keeps for one `(tag, epoch)`. A rotation emits one grant per enrolled device, so an
/// honest steward never gets near it; a grant beyond it is refused.
const MAX_FACTS_PER_SLOT: usize = MAX_AUTHENTIC_GRANTS;

impl DeviceKeyring {
    /// A keyring with no epoch keys and no certificates. `root` is the trust anchor, pinned when the device was
    /// enrolled; give it the setup certificate with [`DeviceKeyring::add_certificate`].
    pub fn new(seal_key: DeviceSealKey, root: RealmRoot) -> Self {
        Self::with_certificates(seal_key, SharedCertStore::new(CertStore::new(root)))
    }

    /// A keyring that reads and extends the replica's certificate facts `certs` (give the replica's partition stores clones
    /// of the same handle: a certificate or a revocation that any of them learns is then known to all, see
    /// [`SharedCertStore`]). The keyring holds no grant yet: offer them with [`DeviceKeyring::accept`].
    pub fn with_certificates(seal_key: DeviceSealKey, certs: SharedCertStore) -> Self {
        Self {
            seal_key,
            root: certs.root(),
            certs_seen: certs.generation(),
            certs,
            slots: BTreeMap::new(),
            tags: BTreeMap::new(),
            floors: BTreeMap::new(),
        }
    }

    /// The pinned realm root.
    pub fn realm_root(&self) -> &RealmRoot {
        &self.root
    }

    /// A copy of the certificates and revocations the replica holds now, which this keyring reads. It holds nothing: it
    /// does not change when the replica learns more, and keeping it stalls no one.
    pub fn certificates(&self) -> CertStore {
        self.certs.snapshot()
    }

    /// The handle on the replica's certificate facts, to give to its partition stores.
    pub fn certificate_handle(&self) -> &SharedCertStore {
        &self.certs
    }

    /// Whether the replica's certificate facts have changed since this keyring last took them into account (a holder of the
    /// same handle learned a certificate or a revocation). While true the keyring answers as if it held no key
    /// ([`DeviceKeyring::tag_of`], [`DeviceKeyring::holds`], [`DeviceKeyring::open`] and the rest fail closed): call
    /// [`DeviceKeyring::sync_certificates`].
    pub fn needs_certificate_sync(&self) -> bool {
        self.certs.generation() != self.certs_seen
    }

    /// Take the replica's certificate facts into account: forget the grants whose certificate no longer counts and find the
    /// clashes again. Every operation that changes the keyring does this first. Returns how many `(tag, epoch)` slots held a
    /// key before and hold none now.
    pub fn sync_certificates(&mut self) -> usize {
        let seen = self.certs.generation();
        if seen == self.certs_seen {
            return 0;
        }
        self.certs_seen = seen;
        self.recompute()
    }

    /// Call `hook` when the certificate facts held raise an alert (two valid certificates with one serial and different
    /// bodies).
    pub fn add_certificate_alert_hook(
        &mut self,
        hook: impl Fn(&super::cert::CertAlert) + Send + Sync + 'static,
    ) {
        self.certs.add_alert_hook(hook);
    }

    /// The public key the steward seals grants to.
    pub fn public(&self) -> DeviceSealPublic {
        self.seal_key.public()
    }

    /// Hold a steward certificate that chains to the pinned root (anything else changes nothing). If it clashes with a
    /// certificate of a different body already held under the same serial, the serial is faulted: neither counts, and
    /// every key this keyring holds only under that serial stops counting.
    pub fn add_certificate(&mut self, cert: &StewardCert) -> D1Result<CertAdded> {
        let added = self.certs.add_certificate(cert)?;
        self.sync_certificates();
        Ok(added)
    }

    /// Hold a realm-root revocation. The named serial counts for nothing from now on, the grants this keyring accepted
    /// under it stop counting, and any epoch key that no remaining grant carries is dropped (so the write floor falls
    /// back to the newest key still held). Later grants under that serial are refused. Idempotent. Grants this keyring
    /// holds that clashed with a dropped one count again, without being offered again.
    pub fn apply_revocation(
        &mut self,
        revocation: &StewardCertRevocation,
    ) -> D1Result<RevocationEffect> {
        let newly_revoked = self.certs.apply_revocation(revocation)?;
        // A revocation another holder learned first (`newly_revoked` is false) still takes effect here.
        let epochs_dropped = self.sync_certificates();
        Ok(RevocationEffect {
            newly_revoked,
            epochs_dropped,
        })
    }

    /// Recompute everything the keyring answers from the facts held: forget the facts whose certificate no longer counts,
    /// find the facts that clash, and rebuild the name and floor tables. Returns how many `(tag, epoch)` slots held a key
    /// before and hold none now.
    fn recompute(&mut self) -> usize {
        let keyed_before: BTreeSet<(PartitionTag, u64)> = self
            .slots
            .iter()
            .filter(|(_, slot)| slot.current().is_some())
            .map(|(slot, _)| *slot)
            .collect();
        // 1. A fact whose certificate stopped counting is forgotten (its key with it), but the generation it carried is
        //    remembered for its slot.
        let guard = self.certs.read();
        let certs = &*guard;
        for slot in self.slots.values_mut() {
            let (gone, kept): (Vec<Fact>, Vec<Fact>) = std::mem::take(&mut slot.facts)
                .into_iter()
                .partition(|f| certs.is_void(f.serial));
            for f in &gone {
                slot.retired_gen = slot.retired_gen.max(Some(f.provenance.gen));
            }
            slot.facts = kept;
        }
        drop(guard);
        self.slots
            .retain(|_, slot| !slot.facts.is_empty() || slot.retired_gen.is_some());
        // 2. What each live fact says, grouped: which tags a name has, which names a tag has, which keys a slot has.
        let mut tags_of_name: BTreeMap<&str, BTreeSet<PartitionTag>> = BTreeMap::new();
        let mut names_of_tag: BTreeMap<PartitionTag, BTreeSet<&str>> = BTreeMap::new();
        let mut keys_of_slot: BTreeMap<(PartitionTag, u64), BTreeSet<[u8; 32]>> = BTreeMap::new();
        for ((tag, epoch), slot) in &self.slots {
            for f in &slot.facts {
                tags_of_name.entry(&f.name).or_default().insert(*tag);
                names_of_tag.entry(*tag).or_default().insert(&f.name);
                keys_of_slot
                    .entry((*tag, *epoch))
                    .or_default()
                    .insert(*f.key.as_bytes());
            }
        }
        let clash_of = |tag: &PartitionTag, epoch: u64, f: &Fact| -> Option<Clash> {
            if tags_of_name[f.name.as_str()].len() > 1 {
                Some(Clash::Name)
            } else if names_of_tag[tag].len() > 1 {
                Some(Clash::Tag)
            } else if keys_of_slot[&(*tag, epoch)].len() > 1 {
                Some(Clash::Key)
            } else {
                None
            }
        };
        let clashes: Vec<(SlotKey, Vec<Option<Clash>>)> = self
            .slots
            .iter()
            .map(|((tag, epoch), slot)| {
                (
                    (*tag, *epoch),
                    slot.facts
                        .iter()
                        .map(|f| clash_of(tag, *epoch, f))
                        .collect(),
                )
            })
            .collect();
        for (key, per_fact) in clashes {
            if let Some(slot) = self.slots.get_mut(&key) {
                for (f, c) in slot.facts.iter_mut().zip(per_fact) {
                    f.clash = c;
                }
            }
        }
        // 3. The tables.
        self.tags.clear();
        self.floors.clear();
        for ((tag, epoch), slot) in &self.slots {
            if !slot.facts.is_empty() {
                let top = self.floors.entry(*tag).or_insert(*epoch);
                *top = (*top).max(*epoch);
            }
            for f in slot.counting() {
                self.tags.insert(f.name.clone(), *tag);
            }
        }
        keyed_before
            .iter()
            .filter(|slot| {
                self.slots
                    .get(*slot)
                    .is_none_or(|held| held.current().is_none())
            })
            .count()
    }

    /// Verify one grant and, if it is addressed to this device, hold what it says. A grant that is not authentic is an
    /// error and changes nothing; one that is authentic but for another device is [`GrantOutcome::NotForThisDevice`] and
    /// changes nothing; one that names a certificate not held yet is [`GrantOutcome::AwaitingCertificate`] and changes
    /// nothing (offer it again once the certificate is held).
    ///
    /// A grant addressed to this device is **held** (see the type's docs). If it counts, the outcome is
    /// [`GrantOutcome::Accepted`]. If it clashes with another counting grant (a partition name already bound to another
    /// tag, a tag already named differently, or a different key for an epoch already held) it is an error, and it is held
    /// all the same: neither it nor the grant it clashes with counts until all but one of them stop counting. A grant
    /// that this keyring already holds is accepted again with no change. More than [`MAX_AUTHENTIC_GRANTS`] distinct
    /// facts for one `(tag, epoch)` are refused.
    pub fn accept(&mut self, grant: &EpochGrant) -> D1Result<GrantOutcome> {
        self.sync_certificates();
        {
            let certs = self.certs.read();
            if matches!(certs.status(grant.cert_serial), CertStatus::Unknown) {
                return Ok(GrantOutcome::AwaitingCertificate);
            }
            grant.verify(&certs)?;
        }
        Ok(match self.accept_verified(grant)? {
            Verified::Accepted => GrantOutcome::Accepted,
            Verified::NotForThisDevice => GrantOutcome::NotForThisDevice,
        })
    }

    /// [`DeviceKeyring::accept`] for a grant whose certificate is held and counts and whose signature has just verified.
    /// Its certificate is known to be held, so waiting for one is not among its outcomes.
    fn accept_verified(&mut self, grant: &EpochGrant) -> D1Result<Verified> {
        let opened = grant.open_verified(&self.certs.read(), &self.seal_key)?;
        let Some(opened) = opened else {
            return Ok(Verified::NotForThisDevice);
        };
        let provenance = Provenance {
            ledger_seq: opened.ledger_seq,
            gen: opened.gen,
        };
        let key_bytes = *opened.key.as_bytes();
        let slot = self.slots.entry((opened.tag, opened.epoch_id)).or_default();
        let existing = slot.facts.iter_mut().find(|f| {
            f.serial == grant.cert_serial
                && f.name == opened.partition
                && *f.key.as_bytes() == key_bytes
        });
        match existing {
            Some(f) => f.provenance = f.provenance.newer(provenance),
            None => {
                if slot.facts.len() >= MAX_FACTS_PER_SLOT {
                    return Err(bad("too many different grants held for one epoch"));
                }
                slot.facts.push(Fact {
                    serial: grant.cert_serial,
                    name: opened.partition.clone(),
                    key: opened.key,
                    provenance,
                    clash: None,
                });
            }
        }
        self.recompute();
        let clash = self
            .slots
            .get(&(opened.tag, opened.epoch_id))
            .and_then(|slot| {
                slot.facts
                    .iter()
                    .find(|f| {
                        f.serial == grant.cert_serial
                            && f.name == opened.partition
                            && *f.key.as_bytes() == key_bytes
                    })
                    .and_then(|f| f.clash)
            });
        match clash {
            None => Ok(Verified::Accepted),
            Some(Clash::Name) => Err(bad("partition is already bound to another tag")),
            Some(Clash::Tag) => Err(bad("tag is already bound to another partition")),
            Some(Clash::Key) => Err(bad("grant would change an epoch key already held")),
        }
    }

    /// Offer the grants stored for an epoch, or for several. Grants that are not addressed to this device are counted, not
    /// reported as errors; a grant that is refused does not stop the others.
    ///
    /// **Slots.** The batch is split into slots by the `(partition tag, epoch)` each grant names, and every bound below
    /// applies to each slot on its own, so grants for one slot never use up another slot's allowance. A grant's slot is
    /// read from its unauthenticated fields, which is harmless: a grant that names a slot it does not belong to is
    /// either not authentic (it costs one signature check there and counts for nothing) or authentic for that slot.
    ///
    /// **Order.** The newest is looked at first. Slots go by epoch, highest first, and among slots of one epoch in the
    /// order in which each first appears in `grants`. Within a slot, grants go by `ledger_seq`, highest first, and grants
    /// with the same `ledger_seq` in the order given. The `ledger_seq` of an authentic grant is covered by the steward's
    /// signature, so an old grant cannot be made to look new; one on a grant that is not authentic can say anything, which
    /// costs only the signature check such a grant costs anyway and never counts toward the authentic bound. So a store
    /// that offers the device's own, newest grant together with any number of older genuine grants for the same slot
    /// cannot keep the device from finding it, as long as fewer than [`MAX_AUTHENTIC_GRANTS`] authentic grants for that
    /// slot are newer than it.
    ///
    /// The work is bounded, whatever the batch holds:
    /// * a batch with more than [`MAX_CANDIDATE_GRANTS`] grants for any one slot is refused whole with
    ///   [`D1Error::TooManyCandidateGrants`], and nothing is tried;
    /// * each grant first costs a certificate lookup and (for one whose certificate counts) one signature check; a grant
    ///   that is not authentic is refused and never counted against the second bound;
    /// * at most [`MAX_AUTHENTIC_GRANTS`] authentic grants are considered (HPKE-opened) per slot, in the order above; once
    ///   that many have been, the rest of that slot is reported in [`GrantReport::not_considered`] without any further
    ///   check;
    /// * a grant byte-identical to an earlier one in the batch is skipped ([`GrantReport::duplicates`]), so repeating one
    ///   authentic grant cannot use up the second bound.
    ///
    /// The total is therefore at most [`MAX_CANDIDATE_GRANTS`] signature checks and [`MAX_AUTHENTIC_GRANTS`] opens for
    /// each slot the batch names; the caller chooses which slots to ask for.
    pub fn accept_all(&mut self, grants: &[EpochGrant]) -> D1Result<GrantReport> {
        self.sync_certificates();
        // Split into slots, keeping the order given inside each.
        let mut by_slot: BTreeMap<(PartitionTag, u64), Vec<usize>> = BTreeMap::new();
        for (i, g) in grants.iter().enumerate() {
            by_slot.entry((g.tag, g.epoch_id)).or_default().push(i);
        }
        if by_slot
            .values()
            .any(|slot| slot.len() > MAX_CANDIDATE_GRANTS)
        {
            return Err(D1Error::TooManyCandidateGrants(MAX_CANDIDATE_GRANTS));
        }
        let mut slots: Vec<((PartitionTag, u64), Vec<usize>)> = by_slot.into_iter().collect();
        // Highest epoch first; among slots of one epoch, the one that appeared first in the batch first.
        slots.sort_by_key(|((_, epoch), indexes)| (std::cmp::Reverse(*epoch), indexes[0]));
        let mut report = GrantReport::default();
        let mut seen: BTreeSet<Vec<u8>> = BTreeSet::new();
        for (_, mut indexes) in slots {
            // Highest signed ledger sequence first; the sort is stable, so ties stay in the order given.
            indexes.sort_by_key(|&i| std::cmp::Reverse(grants[i].ledger_seq));
            let mut considered = 0usize;
            for i in indexes {
                let g = &grants[i];
                if considered >= MAX_AUTHENTIC_GRANTS {
                    report.not_considered += 1;
                    continue;
                }
                if matches!(self.certs.read().status(g.cert_serial), CertStatus::Unknown) {
                    report.awaiting_certificate += 1;
                    continue;
                }
                if !seen.insert(g.to_canonical_bytes()) {
                    report.duplicates += 1;
                    continue;
                }
                // Authenticity first, so that a grant that is not authentic costs the batch nothing but this check.
                let verified = g.verify(&self.certs.read());
                if let Err(e) = verified {
                    report.refused.push(e);
                    continue;
                }
                considered += 1;
                match self.accept_verified(g) {
                    Ok(Verified::Accepted) => report.accepted += 1,
                    Ok(Verified::NotForThisDevice) => report.not_for_this_device += 1,
                    Err(e) => report.refused.push(e),
                }
            }
        }
        Ok(report)
    }

    /// The tag the grants that count give `partition`, if any.
    pub fn tag_of(&self, partition: &str) -> Option<PartitionTag> {
        if self.needs_certificate_sync() {
            return None;
        }
        self.tags.get(partition).copied()
    }

    /// Whether the device holds a key for `epoch_id` of `partition` (a key that counts: not one in dispute).
    pub fn holds(&self, partition: &str, epoch_id: u64) -> bool {
        self.tag_of(partition).is_some_and(|tag| {
            self.slots
                .get(&(tag, epoch_id))
                .is_some_and(|slot| slot.current().is_some())
        })
    }

    /// The writer generation the steward assigned this device for `(tag, epoch_id)`: the one carried by the newest grant
    /// that counts, if the device holds a key for the slot.
    ///
    /// **A revocation never moves it back to an older generation.** If a certificate that carried a higher generation
    /// than the newest grant that still counts is revoked (or faulted), the answer is `None` ("needs a new generation")
    /// until a grant under a certificate that counts brings a generation at least that high: the steward re-issues the
    /// grants of a revoked certificate under its successor. A device that is told `None` must not write to the partition
    /// meanwhile. (A generation is only remembered for as long as the keyring is; a device that is re-enrolled has a new
    /// keyring.)
    pub fn granted_gen(&self, tag: &PartitionTag, epoch_id: u64) -> Option<u32> {
        if self.needs_certificate_sync() {
            return None;
        }
        let slot = self.slots.get(&(*tag, epoch_id))?;
        let gen = slot.current()?.provenance.gen;
        match slot.retired_gen {
            Some(retired) if retired > gen => None,
            _ => Some(gen),
        }
    }

    /// The highest epoch of `partition` this device holds a key for.
    pub fn latest_epoch(&self, partition: &str) -> Option<u64> {
        self.latest_epoch_for_tag(&self.tag_of(partition)?)
    }

    /// The highest epoch of the partition labelled `tag` that any grant counting for this device names: the write floor.
    /// An epoch whose grants are in dispute (see the type's docs) is included, so a device does not fall back to writing
    /// at an older epoch while a newer one is in doubt; it holds no key for it, and sealing at it is
    /// [`D1Error::KeyMissing`].
    pub fn latest_epoch_for_tag(&self, tag: &PartitionTag) -> Option<u64> {
        if self.needs_certificate_sync() {
            return None;
        }
        self.floors.get(tag).copied()
    }

    fn key(&self, tag: &PartitionTag, epoch_id: u64) -> D1Result<&KEpoch> {
        if self.needs_certificate_sync() {
            return Err(D1Error::KeyMissing(format!(
                "{tag} epoch {epoch_id}: the certificate facts changed; sync the keyring"
            )));
        }
        self.slots
            .get(&(*tag, epoch_id))
            .and_then(Slot::current)
            .map(|f| &f.key)
            .ok_or_else(|| D1Error::KeyMissing(format!("{tag} epoch {epoch_id}")))
    }

    /// Open a block with the epoch key this device holds for the block's own tag and epoch. A block of an epoch or
    /// partition the device was never granted is [`D1Error::KeyMissing`].
    pub fn open(&self, block: &D1Block) -> D1Result<Zeroizing<Vec<u8>>> {
        block.open(self.key(&block.tag, block.epoch_id)?)
    }

    /// Seal a new block for `(partition, epoch_id)` with the key this device holds for it (see
    /// [`DeviceKeyring::seal_for_tag`]). A partition no accepted grant named is [`D1Error::KeyMissing`].
    pub fn seal(&self, partition: &str, epoch_id: u64, plaintext: &[u8]) -> D1Result<D1Block> {
        let tag = self
            .tag_of(partition)
            .ok_or_else(|| D1Error::KeyMissing(partition.to_string()))?;
        self.seal_for_tag(&tag, epoch_id, plaintext)
    }

    /// Seal a new block for `(tag, epoch_id)` with the key this device holds for it. Refuses
    /// ([`D1Error::EpochBelowMinimum`]) an epoch below the latest this device holds for the partition: a steward-signed
    /// grant is an authenticated floor, so a device whose copy of the partition state is stale cannot be talked into
    /// sealing new data at an epoch a revoked device can still open.
    pub fn seal_for_tag(
        &self,
        tag: &PartitionTag,
        epoch_id: u64,
        plaintext: &[u8],
    ) -> D1Result<D1Block> {
        if let Some(latest) = self.latest_epoch_for_tag(tag) {
            if epoch_id < latest {
                return Err(D1Error::EpochBelowMinimum {
                    epoch: epoch_id,
                    minimum: latest,
                });
            }
        }
        D1Block::seal(tag, epoch_id, self.key(tag, epoch_id)?, plaintext)
    }
}

impl std::fmt::Debug for DeviceKeyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceKeyring")
            .field("slots", &self.slots.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::d1::cert::test_realm_id;
    use crate::d1::seal::hpke_seal_with_rng;
    use crate::d1::seal::test_rng::FixedRng;
    use ed25519_dalek::SigningKey;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    fn seq(start: u8) -> [u8; 32] {
        std::array::from_fn(|i| start.wrapping_add(i as u8))
    }

    fn root_key() -> SigningKey {
        SigningKey::from_bytes(&[0x11; 32])
    }

    fn root() -> RealmRoot {
        RealmRoot::new(
            &root_key().verifying_key(),
            crate::d1::cert::test_realm_id(),
        )
        .unwrap()
    }

    fn signer() -> StewardSigner {
        let steward = SigningKey::from_bytes(&[0x22; 32]);
        let seal = DeviceSealKey::from_bytes([0x55; 32]).public();
        let cert = StewardCert::issue(
            &root_key(),
            &crate::d1::cert::test_realm_id(),
            5,
            &steward.verifying_key(),
            &seal,
        )
        .unwrap();
        StewardSigner::new(steward, cert).unwrap()
    }

    /// What a device that was given the steward's certificate holds.
    fn certs() -> CertStore {
        let mut store = CertStore::new(root());
        store.add_certificate(signer().cert()).unwrap();
        store
    }

    fn device() -> DeviceSealKey {
        DeviceSealKey::from_bytes([0x33; 32])
    }

    fn tag() -> PartitionTag {
        PartitionTag::from_bytes(std::array::from_fn(|i| 0xa0 + i as u8))
    }

    const NAME: &str = "person:dj/private";

    fn spec() -> GrantSpec<'static> {
        GrantSpec {
            tag: tag(),
            partition: NAME,
            epoch_id: 3,
            ledger_seq: 42,
            gen: 7,
        }
    }

    fn k_epoch() -> KEpoch {
        KEpoch::from_bytes(seq(0x40))
    }

    // Produced by a separate program (RFC 9180 HPKE and the layouts in the module docs built by hand, checked against the
    // RFC 9180 A.2.1 vector first; Ed25519 checked against a pure-Python RFC 8032 implementation): the certificate of
    // `signer()` (serial 5), spec above, device seal key 0x33 * 32, ephemeral HPKE seed 0x77 * 32.
    // 20 + 1 + 16 + 8 + 8 + 32 + 4 + 184 + 4 + 64 = 341 bytes, for every partition name.
    const GOLDEN_GRANT: &str = "\
        62656e69786f732d64312d6772616e742d76320002a0a1a2a3a4a5a6a7a8a9aaabacadaeaf00000000000000030000000000\
        00002ae62492d40ab10d0f43fdaa89e1f2107e1e2d059d23a1f00c487a7e62b5c6e67d000000b87c26f78967f2e2c5ba0c45\
        032d394bc12ce1c4a5589ba0cb8d9c98de7cb671934306112f8611d45f8ec70b29da44d7e753f97e1ac981d0de4179eb169a\
        c69104a384f14aa718ff93ec057b2a3f94916ba5441a82a7f531f22e3a953199a4cc7ccf992f74870684237a8ece3c29928f\
        05b5195e55c61d4439af64785c53080a0191b6932d0cb8804f308252afdf06b31eb7e31ed3d48eca85fe35d7cf0168974ea3\
        2189d17e7c4a09491b5272b3120ee14124b8fd97e166c900000005cfd265ffdb7e69757319380079c3da4ee2aaf80d1b842b\
        1b4e410ab3740b8ff016d7298ff97ff20a5ba30413330249c683ca33e1e8402923f91a399d3ee52500";

    // The same layout for the shortest canonical partition id (`household/a`, 11 bytes) and writer generation 1: the sealed
    // part, and so the whole grant, has the same length as the one above. Made by the same program.
    const GOLDEN_GRANT_SHORT: &str = "\
        62656e69786f732d64312d6772616e742d76320002a0a1a2a3a4a5a6a7a8a9aaabacadaeaf00000000000000030000000000\
        00002ae62492d40ab10d0f43fdaa89e1f2107e1e2d059d23a1f00c487a7e62b5c6e67d000000b87c26f78967f2e2c5ba0c45\
        032d394bc12ce1c4a5589ba0cb8d9c98de7cb67193430611359e1bd35f84c15e21d444c6953a8f1f6eac81d0de4179eb169a\
        c69104a384f14aa718ff93ec057b2a3f94916ba5441a82a7f531f22e3a953199a4cc7ccf992f74870684237a8ece3c29928f\
        05b5195e55c61d4439af64785c53080a0191b6932d0cb8804f308252afdf06b31eb7e31ed3d48eca85fe35d7cf0168974ea3\
        2189d17e7c4a0f1d3b9e1d84dfeb5c07432f8c3a925efd00000005b0325c99520daac97a00186f03df5bfa82848fc66b805e\
        ac6cdce4e3f43991ff6d2b98ac942fdc9425aa96fa2ef01a2d6bb0a503f8a6c6dcbd10468f9651400f";

    fn issue_golden() -> EpochGrant {
        let ikm = [0x77u8; 32];
        EpochGrant::issue_with(
            &signer(),
            &spec(),
            &device().public(),
            &k_epoch(),
            &mut |to, info, aad, pt| hpke_seal_with_rng(&mut FixedRng(&ikm), to, info, aad, pt),
        )
        .unwrap()
    }

    #[test]
    fn the_golden_grant_is_pinned() {
        let g = issue_golden();
        assert_eq!(g.to_canonical_bytes(), h(GOLDEN_GRANT));
        assert_eq!(h(GOLDEN_GRANT).len(), 341);
        assert_eq!(
            g.enc,
            h("e62492d40ab10d0f43fdaa89e1f2107e1e2d059d23a1f00c487a7e62b5c6e67d")[..]
        );
        assert_eq!(g.sealed.len(), 184);
    }

    #[test]
    fn the_short_name_golden_grant_is_pinned_and_as_long_as_the_long_one() {
        let ikm = [0x77u8; 32];
        let short = EpochGrant::issue_with(
            &signer(),
            &GrantSpec {
                partition: "household/a",
                gen: 1,
                ..spec()
            },
            &device().public(),
            &k_epoch(),
            &mut |to, info, aad, pt| hpke_seal_with_rng(&mut FixedRng(&ikm), to, info, aad, pt),
        )
        .unwrap();
        assert_eq!(short.to_canonical_bytes(), h(GOLDEN_GRANT_SHORT));
        assert_eq!(h(GOLDEN_GRANT_SHORT).len(), h(GOLDEN_GRANT).len());
        let opened = short.open(&certs(), &device()).unwrap().unwrap();
        assert_eq!((opened.partition.as_str(), opened.gen), ("household/a", 1));
    }

    #[test]
    fn every_grant_has_the_same_sealed_length_whatever_the_name() {
        let s = signer();
        let lens: Vec<usize> = [
            "household/a",
            "person:al/private",
            "person:alice/private",
            "household/stewardship",
            &format!("person:{}/private", "x".repeat(64)),
            &format!("household/{}", "y".repeat(64)),
        ]
        .into_iter()
        .map(|name| {
            let g = EpochGrant::issue(
                &s,
                &GrantSpec {
                    partition: name,
                    ..spec()
                },
                &device().public(),
                &k_epoch(),
            )
            .unwrap();
            assert_eq!(
                g.open(&certs(), &device())
                    .unwrap()
                    .expect("addressed to this device")
                    .partition,
                name
            );
            assert_eq!(g.to_canonical_bytes().len(), 341, "{name}");
            g.sealed.len()
        })
        .collect();
        assert!(lens.iter().all(|&n| n == 184), "{lens:?}");
    }

    #[test]
    fn the_plaintext_is_the_same_length_for_names_of_one_and_of_128_bytes() {
        // The plaintext layer takes any name up to the cap (the canonical-id check is the caller's); one over is refused.
        let one = sealed_plaintext(&k_epoch(), "a", 7).unwrap();
        let max = sealed_plaintext(&k_epoch(), &"b".repeat(MAX_PARTITION_LEN), 7).unwrap();
        assert_eq!((one.len(), max.len()), (168, 168));
        assert_eq!(&one[32..36], &1u32.to_be_bytes());
        assert_eq!(&max[32..36], &128u32.to_be_bytes());
        assert_eq!(one[36], b'a');
        assert!(one[37..36 + 128].iter().all(|&b| b == 0));
        assert_eq!(&one[164..], &7u32.to_be_bytes());
        assert_eq!(&max[164..], &7u32.to_be_bytes());
        assert!(matches!(
            sealed_plaintext(&k_epoch(), &"c".repeat(MAX_PARTITION_LEN + 1), 7),
            Err(D1Error::InvalidPartition(_))
        ));
    }

    #[test]
    fn the_golden_bytes_parse_verify_and_open_without_the_issuing_code() {
        let g = EpochGrant::from_canonical_bytes(&h(GOLDEN_GRANT)).unwrap();
        assert_eq!(g.to_canonical_bytes(), h(GOLDEN_GRANT));
        g.verify(&certs()).unwrap();
        let opened = g
            .open(&certs(), &device())
            .unwrap()
            .expect("addressed to this device");
        assert_eq!(opened.key.as_bytes(), &seq(0x40));
        assert_eq!(opened.partition, NAME);
        assert_eq!(
            (opened.tag, opened.epoch_id, opened.ledger_seq, opened.gen),
            (tag(), 3, 42, 7)
        );
        // Another device opens nothing.
        assert!(g
            .open(&certs(), &DeviceSealKey::from_bytes([0x34; 32]))
            .unwrap()
            .is_none());
    }

    #[test]
    fn the_steward_signature_is_verified_strictly() {
        use ed25519_dalek::Verifier;
        // A signature only the steward key's holder can make, with a small-order R (the identity point): a lenient
        // verifier accepts it, a strict one refuses it. Made by a separate program from the specification.
        let sig: [u8; 64] = h("0100000000000000000000000000000000000000000000000000000000000000455636f016874d697d9235ecb68f8f213683da28ab2f6b929d8e831c81a58e0d")
            .try_into()
            .unwrap();
        let mut g = issue_golden();
        g.signature = sig;
        assert!(
            SigningKey::from_bytes(&[0x22; 32])
                .verifying_key()
                .verify(
                    &g.signing_bytes(&test_realm_id()),
                    &Signature::from_bytes(&sig)
                )
                .is_ok(),
            "control: the lenient check accepts this signature"
        );
        assert_eq!(g.verify(&certs()).unwrap_err(), D1Error::BadSignature);
        assert_eq!(
            g.open(&certs(), &device()).unwrap_err(),
            D1Error::BadSignature
        );
    }

    #[test]
    fn a_resigned_change_to_any_bound_field_does_not_open() {
        // Even an issuer that holds the steward key and re-signs cannot relabel a grant: the HPKE info and aad still refuse
        // every change to the tag, epoch and ledger sequence, and to the realm and recipient the info names.
        let s = signer();
        let g = issue_golden();
        let resign = |mut t: EpochGrant| {
            t.signature = s.sign(&t.signing_bytes(&test_realm_id()));
            t
        };
        let mut other_tag = g.clone();
        other_tag.tag = PartitionTag::from_bytes([0x55; 16]);
        let mut other_epoch = g.clone();
        other_epoch.epoch_id += 1;
        let mut other_seq = g.clone();
        other_seq.ledger_seq += 1;
        for (what, t) in [
            ("tag", other_tag),
            ("epoch", other_epoch),
            ("ledger_seq", other_seq),
        ] {
            let t = resign(t);
            t.verify(&certs()).unwrap();
            assert!(t.open(&certs(), &device()).unwrap().is_none(), "{what}");
        }
        // Without the re-signature the signature already fails, before any HPKE work.
        let mut t = g.clone();
        t.ledger_seq += 1;
        assert_eq!(
            t.open(&certs(), &device()).unwrap_err(),
            D1Error::BadSignature
        );
    }

    /// A grant sealed with a caller-chosen `info`, signed by the real steward.
    fn with_info(info: Vec<u8>) -> EpochGrant {
        let ikm = [0x77u8; 32];
        EpochGrant::issue_with(
            &signer(),
            &spec(),
            &device().public(),
            &k_epoch(),
            &mut |to, _info, aad, pt| hpke_seal_with_rng(&mut FixedRng(&ikm), to, &info, aad, pt),
        )
        .unwrap()
    }

    #[test]
    fn the_signature_covers_the_realm_id_so_a_grant_of_another_realm_does_not_verify_here() {
        // The same steward key under the same serial in a second realm (same root, another realm id): a certificate of that
        // realm is a valid certificate here in every respect but the realm id, and its grants are signed over its own
        // realm id.
        use ed25519_dalek::Signer;
        let other_realm: [u8; 32] = std::array::from_fn(|i| 0xc0 + i as u8);
        let steward = SigningKey::from_bytes(&[0x22; 32]);
        let seal = DeviceSealKey::from_bytes([0x55; 32]).public();
        let their_cert = StewardCert::issue(
            &root_key(),
            &other_realm,
            5,
            &steward.verifying_key(),
            &seal,
        )
        .unwrap();
        let theirs = StewardSigner::new(steward, their_cert).unwrap();
        let g = EpochGrant::issue(&theirs, &spec(), &device().public(), &k_epoch()).unwrap();
        // Checked against their own realm's store it verifies; checked against this realm's, which holds the very same key
        // under the very same serial, it does not.
        let mut their_store =
            CertStore::new(RealmRoot::new(&root_key().verifying_key(), other_realm).unwrap());
        their_store.add_certificate(theirs.cert()).unwrap();
        g.verify(&their_store).unwrap();
        assert_eq!(g.verify(&certs()).unwrap_err(), D1Error::BadSignature);
        // And the signed bytes of one realm are not the signed bytes of the other.
        assert_ne!(
            g.signing_bytes(&other_realm),
            g.signing_bytes(&test_realm_id())
        );
        // The same grant, re-signed over this realm's id by the same key, verifies here (the bytes differ only in the
        // signature), so the realm id is exactly what the signature depended on.
        let mut resigned = g.clone();
        resigned.signature = SigningKey::from_bytes(&[0x22; 32])
            .sign(&resigned.signing_bytes(&test_realm_id()))
            .to_bytes();
        resigned.verify(&certs()).unwrap();
        assert_ne!(resigned.signature, g.signature);
    }

    #[test]
    fn the_hpke_info_binds_realm_tag_epoch_and_the_recipients_own_key() {
        let s = signer();
        let realm = s.cert().realm_id;
        let recipient = device().public();
        let info = |realm: &[u8; 32], tag: &PartitionTag, epoch: u64, to: &DeviceSealPublic| {
            hpke_info(realm, tag, epoch, to)
        };
        // Control: the info the opener builds opens.
        let good = with_info(info(&realm, &tag(), 3, &recipient));
        assert!(good.open(&certs(), &device()).unwrap().is_some());
        // Each component, changed alone, in an otherwise authentic grant.
        let other_recipient = DeviceSealKey::from_bytes([0x35; 32]).public();
        let cases = [
            ("realm", info(&[9; 32], &tag(), 3, &recipient)),
            (
                "tag",
                info(&realm, &PartitionTag::from_bytes([1; 16]), 3, &recipient),
            ),
            ("epoch", info(&realm, &tag(), 4, &recipient)),
            ("recipient key", info(&realm, &tag(), 3, &other_recipient)),
        ];
        for (what, bad_info) in cases {
            let g = with_info(bad_info);
            g.verify(&certs()).unwrap();
            assert!(
                g.open(&certs(), &device()).unwrap().is_none(),
                "info {what}"
            );
        }
    }

    #[test]
    fn a_signed_grant_with_an_impossible_sealed_length_is_an_error_not_someone_elses() {
        let s = signer();
        let g = issue_golden();
        for (n, malformed) in [
            (0, true),
            (SEALED_LEN - 1, true),
            (SEALED_LEN, false),
            (SEALED_LEN + 1, true),
            (SEALED_LEN + 100, true),
        ] {
            let mut t = g.clone();
            t.sealed = vec![0xab; n];
            t.signature = s.sign(&t.signing_bytes(&test_realm_id()));
            t.verify(&certs()).unwrap();
            let r = t.open(&certs(), &device());
            if malformed {
                assert!(matches!(r, Err(D1Error::InvalidGrant(_))), "{n}: {r:?}");
            } else {
                // A well-sized blob that is not a seal to this device: simply not its own.
                assert!(matches!(r, Ok(None)), "{n}: {r:?}");
            }
        }
    }

    #[test]
    fn the_sealed_part_is_strictly_formed() {
        // A steward-signed grant whose sealed plaintext is malformed is an error (the HPKE open succeeded, so it was
        // meant for this device), not "not mine".
        let s = signer();
        let ikm = [0x77u8; 32];
        let build = |pt: Vec<u8>| {
            EpochGrant::issue_with(
                &s,
                &spec(),
                &device().public(),
                &k_epoch(),
                &mut |to, info, aad, _| hpke_seal_with_rng(&mut FixedRng(&ikm), to, info, aad, &pt),
            )
            .unwrap()
        };
        let name = NAME.as_bytes();
        let mut good = k_epoch().as_bytes().to_vec();
        good.extend_from_slice(&(name.len() as u32).to_be_bytes());
        good.extend_from_slice(name);
        good.resize(32 + 4 + MAX_PARTITION_LEN, 0);
        good.extend_from_slice(&7u32.to_be_bytes());
        assert_eq!(good.len(), PLAINTEXT_LEN);
        assert!(build(good.clone())
            .open(&certs(), &device())
            .unwrap()
            .is_some());

        let mut trailing = good.clone();
        trailing.push(0);
        let no_gen = good[..good.len() - 1].to_vec();
        let mut not_utf8 = good.clone();
        not_utf8[32 + 4] = 0xff;
        let mut not_canonical = k_epoch().as_bytes().to_vec();
        let bad_name = b"person:PERSON-A/private";
        not_canonical.extend_from_slice(&(bad_name.len() as u32).to_be_bytes());
        not_canonical.extend_from_slice(bad_name);
        not_canonical.resize(32 + 4 + MAX_PARTITION_LEN, 0);
        not_canonical.extend_from_slice(&7u32.to_be_bytes());
        let mut long_name = good.clone();
        long_name[32..36].copy_from_slice(&(MAX_PARTITION_LEN as u32 + 1).to_be_bytes());
        let mut overlong_len = good.clone();
        overlong_len[32..36].copy_from_slice(&u32::MAX.to_be_bytes());
        // Padding that is not zero, wherever it sits: the byte right after the name, in the middle, and the last one. The
        // name is still the same `name_len` bytes, so only the padding rule can refuse these.
        let pad_start = 36 + name.len();
        let pad_end = 36 + MAX_PARTITION_LEN;
        let mut dirty_first = good.clone();
        dirty_first[pad_start] = 1;
        let mut dirty_middle = good.clone();
        dirty_middle[(pad_start + pad_end) / 2] = 0x80;
        let mut dirty_last = good.clone();
        dirty_last[pad_end - 1] = 1;
        // A length that stops short of the name leaves name bytes in the padding.
        let mut short_len = good.clone();
        short_len[32..36].copy_from_slice(&(name.len() as u32 - 1).to_be_bytes());
        // The old layout, no padding: a different total length.
        let mut unpadded = k_epoch().as_bytes().to_vec();
        unpadded.extend_from_slice(&(name.len() as u32).to_be_bytes());
        unpadded.extend_from_slice(name);
        unpadded.extend_from_slice(&7u32.to_be_bytes());
        for (what, pt) in [
            ("trailing byte", trailing),
            ("truncated generation", no_gen),
            ("name not utf-8", not_utf8),
            ("name not canonical", not_canonical),
            ("name length over the cap", long_name),
            ("name length past the end", overlong_len),
            ("non-zero padding right after the name", dirty_first),
            ("non-zero padding in the middle", dirty_middle),
            ("non-zero padding in the last byte", dirty_last),
            ("length shorter than the name", short_len),
            ("unpadded name", unpadded),
            ("only a key", good[..32].to_vec()),
            ("nothing", vec![]),
        ] {
            let g = build(pt);
            assert!(g.open(&certs(), &device()).is_err(), "{what}");
        }
    }

    /// A steward-signed grant whose sealed plaintext is `pt`, addressed to `device()`.
    fn grant_with_plaintext(pt: Vec<u8>) -> EpochGrant {
        let ikm = [0x77u8; 32];
        EpochGrant::issue_with(
            &signer(),
            &spec(),
            &device().public(),
            &k_epoch(),
            &mut |to, info, aad, _| hpke_seal_with_rng(&mut FixedRng(&ikm), to, info, aad, &pt),
        )
        .unwrap()
    }

    /// `K_epoch || u32be(name_len) || field || u32be(7)`, where `field` is exactly 128 bytes: the name, then `fill`.
    fn plaintext_of(name_len: u32, name: &[u8], fill: u8) -> Vec<u8> {
        let mut pt = k_epoch().as_bytes().to_vec();
        pt.extend_from_slice(&name_len.to_be_bytes());
        pt.extend_from_slice(name);
        pt.resize(32 + 4 + MAX_PARTITION_LEN, fill);
        pt.extend_from_slice(&7u32.to_be_bytes());
        pt
    }

    #[test]
    fn the_name_length_and_the_padding_are_checked_separately_and_exactly() {
        let open = |pt| grant_with_plaintext(pt).open(&certs(), &device());
        // A name of exactly 128 bytes fits the field (it is the padding rule's boundary, not an error of the field); it is
        // refused only because it is not a canonical partition id.
        assert!(matches!(
            open(plaintext_of(128, &[b'x'; 128], 0)),
            Err(D1Error::InvalidPartition(_))
        ));
        // One more than the field can hold is a malformed grant.
        assert!(matches!(
            open(plaintext_of(129, &[b'x'; 128], 0)),
            Err(D1Error::InvalidGrant(_))
        ));
        // Lengths that would fit once wrapped or truncated are still malformed: the field is all zeros here, so only the
        // length itself can refuse them as a grant (rather than as a partition id).
        for n in [129, 258, 256, 0x1_0000, u32::MAX] {
            assert!(
                matches!(open(plaintext_of(n, b"", 0)), Err(D1Error::InvalidGrant(_))),
                "{n}"
            );
        }
        // A canonical name with its padding filled with anything but zero is a malformed grant, not a partition error.
        assert!(matches!(
            open(plaintext_of(NAME.len() as u32, NAME.as_bytes(), 0xff)),
            Err(D1Error::InvalidGrant(_))
        ));
        // The control: the same with zero padding opens.
        assert!(open(plaintext_of(NAME.len() as u32, NAME.as_bytes(), 0))
            .unwrap()
            .is_some());
        // A zero-length name is not a partition id.
        assert!(matches!(
            open(plaintext_of(0, b"", 0)),
            Err(D1Error::InvalidPartition(_))
        ));
    }

    #[test]
    fn issuing_refuses_a_name_that_is_not_a_canonical_partition_id() {
        let s = signer();
        for name in [
            "person:PERSON-A/private",
            "p",
            "",
            "household/Media",
            "person:person-a",
            "household/",
        ] {
            let spec = GrantSpec {
                partition: name,
                ..spec()
            };
            assert!(
                matches!(
                    EpochGrant::issue(&s, &spec, &device().public(), &k_epoch()),
                    Err(D1Error::InvalidPartition(_))
                ),
                "{name:?}"
            );
        }
        for name in [
            "person:person-a/private",
            "household/media",
            "household/stewardship",
        ] {
            let spec = GrantSpec {
                partition: name,
                ..spec()
            };
            assert!(EpochGrant::issue(&s, &spec, &device().public(), &k_epoch()).is_ok());
        }
    }

    /// An authentic grant (steward-signed) of the golden spec for the key `to`, under ledger sequence `seq`.
    fn grant_to(to: &DeviceSealPublic, seq: u64) -> EpochGrant {
        EpochGrant::issue(
            &signer(),
            &GrantSpec {
                ledger_seq: seq,
                ..spec()
            },
            to,
            &k_epoch(),
        )
        .unwrap()
    }

    /// `n` authentic grants for a device that is not `device()`, each different (the ledger sequence differs).
    fn others(n: usize) -> Vec<EpochGrant> {
        let to = DeviceSealKey::from_bytes([0x34; 32]).public();
        (0..n).map(|i| grant_to(&to, 1000 + i as u64)).collect()
    }

    /// A grant that is well formed and names the certificate the keyring holds, but whose signature is wrong. Each one
    /// differs from the others.
    fn junk(i: usize) -> EpochGrant {
        let mut g = grant_to(
            &DeviceSealKey::from_bytes([0x34; 32]).public(),
            5000 + i as u64,
        );
        g.signature[0] ^= 1;
        g
    }

    fn ring() -> DeviceKeyring {
        let mut ring = DeviceKeyring::new(device(), root());
        ring.add_certificate(signer().cert()).unwrap();
        ring
    }

    fn mine() -> EpochGrant {
        grant_to(&device().public(), 42)
    }

    #[test]
    fn a_batch_over_the_candidate_bound_is_refused_whole_before_any_work() {
        assert_eq!((MAX_CANDIDATE_GRANTS, MAX_AUTHENTIC_GRANTS), (256, 64));
        let mut batch = vec![mine()];
        batch.extend((1..MAX_CANDIDATE_GRANTS + 1).map(junk));
        assert_eq!(batch.len(), MAX_CANDIDATE_GRANTS + 1);
        let mut r = ring();
        counters::reset();
        assert_eq!(
            r.accept_all(&batch).unwrap_err(),
            D1Error::TooManyCandidateGrants(256)
        );
        assert_eq!(counters::get(), (0, 0), "no signature was checked");
        assert!(!r.holds(NAME, 3), "the device's own grant was not tried");
        // The same batch one shorter is looked at.
        batch.pop();
        let report = r.accept_all(&batch).unwrap();
        assert_eq!(report.accepted, 1);
        assert_eq!(report.refused.len(), 255);
        assert!(r.holds(NAME, 3));
    }

    #[test]
    fn junk_grants_cost_one_signature_check_each_and_no_hpke_open() {
        let batch: Vec<EpochGrant> = (0..MAX_CANDIDATE_GRANTS).map(junk).collect();
        let mut r = ring();
        counters::reset();
        let report = r.accept_all(&batch).unwrap();
        assert_eq!(counters::get(), (256, 0));
        assert_eq!(report.refused.len(), 256);
        assert!(report.refused.iter().all(|e| *e == D1Error::BadSignature));
        assert_eq!(report.accepted + report.not_for_this_device, 0);
        assert_eq!(report.not_considered, 0);
        // A grant naming a certificate that is not held is not even checked.
        let waiting: Vec<EpochGrant> = (0..MAX_CANDIDATE_GRANTS)
            .map(|i| {
                let mut g = junk(i);
                g.cert_serial = 77;
                g
            })
            .collect();
        counters::reset();
        let report = r.accept_all(&waiting).unwrap();
        assert_eq!(counters::get(), (0, 0));
        assert_eq!(report.awaiting_certificate, 256);
    }

    #[test]
    fn junk_does_not_use_up_the_authentic_bound_and_the_device_still_finds_its_grant() {
        // 192 grants with a bad signature, then 63 authentic ones for others, then the device's own: 256 in all.
        let mut batch: Vec<EpochGrant> = (0..192).map(junk).collect();
        batch.extend(others(63));
        batch.push(mine());
        assert_eq!(batch.len(), MAX_CANDIDATE_GRANTS);
        let mut r = ring();
        counters::reset();
        let report = r.accept_all(&batch).unwrap();
        assert_eq!(report.accepted, 1);
        assert_eq!(report.not_for_this_device, 63);
        assert_eq!(report.refused.len(), 192);
        assert_eq!(report.not_considered, 0);
        // 256 signature checks (one per grant) and 64 opens (the authentic ones), never more.
        assert_eq!(counters::get(), (256, 64));
        assert!(r.holds(NAME, 3));
    }

    /// `n` authentic grants for a device that is not `device()` under one ledger sequence (so that, newest first, they stay in
    /// the order given).
    fn others_at(n: usize, seq: u64) -> Vec<EpochGrant> {
        let to = DeviceSealKey::from_bytes([0x34; 32]).public();
        (0..n).map(|_| grant_to(&to, seq)).collect()
    }

    #[test]
    fn at_most_sixty_four_authentic_grants_are_considered_and_the_rest_cost_nothing() {
        // All under one ledger sequence (the device's own is 42), so the order given is the order tried.
        for (position, found) in [(0, true), (62, true), (63, true), (64, false), (99, false)] {
            let mut batch = others_at(100, 42);
            batch.insert(position, mine());
            batch.pop();
            assert_eq!(batch.len(), 100);
            let mut r = ring();
            counters::reset();
            let report = r.accept_all(&batch).unwrap();
            assert_eq!(report.accepted == 1, found, "position {position}");
            assert_eq!(r.holds(NAME, 3), found, "position {position}");
            assert_eq!(
                report.accepted + report.not_for_this_device,
                64,
                "position {position}"
            );
            assert_eq!(report.not_considered, 36, "position {position}");
            assert_eq!(counters::get(), (64, 64), "position {position}");
        }
    }

    #[test]
    fn a_repeated_grant_is_skipped_and_does_not_use_up_the_authentic_bound() {
        let other = others(1).remove(0);
        let mut batch = vec![other; 100];
        batch.push(mine());
        let mut r = ring();
        counters::reset();
        let report = r.accept_all(&batch).unwrap();
        assert_eq!(report.duplicates, 99);
        assert_eq!((report.accepted, report.not_for_this_device), (1, 1));
        assert_eq!(report.not_considered, 0);
        assert_eq!(counters::get(), (2, 2));
        // A grant that differs only in its signature is not a repeat: it is refused, and cannot hide the real one.
        let mut tampered = mine();
        tampered.signature[1] ^= 1;
        let mut r = ring();
        let report = r.accept_all(&[tampered, mine()]).unwrap();
        assert_eq!(
            (report.accepted, report.duplicates, report.refused.len()),
            (1, 0, 1)
        );
    }

    #[test]
    fn the_wire_form_is_strict_and_bounded() {
        let bytes = h(GOLDEN_GRANT);
        for cut in 0..bytes.len() {
            assert!(
                EpochGrant::from_canonical_bytes(&bytes[..cut]).is_err(),
                "cut {cut}"
            );
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(EpochGrant::from_canonical_bytes(&longer).is_err());
        let mut bad_magic = bytes.clone();
        bad_magic[MAGIC.len() - 2] = b'1';
        assert!(EpochGrant::from_canonical_bytes(&bad_magic).is_err());
        for version in (0..=255u8).filter(|&v| v != GRANT_VERSION) {
            let mut t = bytes.clone();
            t[MAGIC.len()] = version;
            assert!(
                EpochGrant::from_canonical_bytes(&t).is_err(),
                "version {version}"
            );
        }
        // The sealed length: its own field is 4 bytes at a fixed offset.
        let at = MAGIC.len() + 1 + 16 + 8 + 8 + 32;
        let sealed_len = u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        assert_eq!(sealed_len, 184);
        // Re-cut the grant with a sealed part of every length around the one length there is: only SEALED_LEN parses.
        let rebuild = |n: usize| {
            let mut t = bytes[..at].to_vec();
            t.extend_from_slice(&(n as u32).to_be_bytes());
            t.resize(t.len() + n, 0xab);
            t.extend_from_slice(&bytes[at + 4 + sealed_len..]);
            t
        };
        for n in [
            0,
            1,
            57,
            73,
            SEALED_LEN - 1,
            SEALED_LEN + 1,
            SEALED_LEN + 100,
        ] {
            assert!(
                EpochGrant::from_canonical_bytes(&rebuild(n)).is_err(),
                "sealed {n}"
            );
        }
        assert!(EpochGrant::from_canonical_bytes(&rebuild(SEALED_LEN)).is_ok());
        assert_eq!(SEALED_LEN, 184);
        // A grant with another version's magic is refused on its magic.
        let mut old = b"benixos-d1-grant-v1\0".to_vec();
        old.push(1);
        old.extend_from_slice(&bytes[MAGIC.len() + 1..]);
        assert!(EpochGrant::from_canonical_bytes(&old).is_err());
    }

    /// The grants of one slot under `tag`/`epoch`, the device's own among them, as a different tag or epoch than the golden spec.
    fn grant_in(
        tag: PartitionTag,
        epoch: u64,
        seq: u64,
        to: &DeviceSealPublic,
        k: &KEpoch,
    ) -> EpochGrant {
        EpochGrant::issue(
            &signer(),
            &GrantSpec {
                tag,
                epoch_id: epoch,
                ledger_seq: seq,
                ..spec()
            },
            to,
            k,
        )
        .unwrap()
    }

    #[test]
    fn the_devices_own_newest_grant_is_found_among_any_number_of_older_genuine_grants_for_the_same_slot(
    ) {
        // 64 old genuine grants for other devices (ledger sequences 1..=64), then the device's own newest (ledger 500):
        // newest first, wherever it sits in the batch, the device's own grant is the first one tried.
        for position in [0, 1, 32, 64] {
            let to = DeviceSealKey::from_bytes([0x34; 32]).public();
            let mut batch: Vec<EpochGrant> = (0..64).map(|i| grant_to(&to, 1 + i)).collect();
            batch.insert(position, grant_to(&device().public(), 500));
            assert_eq!(batch.len(), 65);
            let mut r = ring();
            counters::reset();
            let report = r.accept_all(&batch).unwrap();
            assert_eq!(report.accepted, 1, "position {position}");
            assert_eq!(report.not_for_this_device, 63, "position {position}");
            assert_eq!(report.not_considered, 1, "position {position}");
            assert_eq!(counters::get(), (64, 64), "position {position}");
            assert!(r.holds(NAME, 3));
            assert_eq!(r.granted_gen(&tag(), 3), Some(7));
        }
    }

    #[test]
    fn the_bound_is_per_slot_so_grants_for_another_tag_or_epoch_cannot_use_up_this_slots_allowance()
    {
        let to = DeviceSealKey::from_bytes([0x34; 32]).public();
        let k = k_epoch();
        let other_tag = PartitionTag::from_bytes([0x61; 16]);
        // 64 genuine grants in another partition, 64 in another epoch of this one, then the device's own, all newer than
        // its own: nothing in them is in its slot.
        let mut batch: Vec<EpochGrant> = Vec::new();
        batch.extend((0..64).map(|i| grant_in(other_tag, 3, 9000 + i, &to, &k)));
        batch.extend((0..64).map(|i| grant_in(tag(), 4, 9000 + i, &to, &k)));
        batch.push(mine());
        let mut r = ring();
        counters::reset();
        let report = r.accept_all(&batch).unwrap();
        assert_eq!(report.accepted, 1);
        assert_eq!(report.not_for_this_device, 128);
        assert_eq!(report.not_considered, 0);
        assert!(r.holds(NAME, 3));
        // Each slot got its own 64 opens.
        assert_eq!(counters::get(), (129, 129));
        // More than 64 authentic grants in the device's own slot that are newer than its own use up the allowance: that is
        // the bound, and it is what a rotation (at most 64 devices) never exceeds.
        let mut newer_than_mine = others_at(64, 9000);
        newer_than_mine.push(mine());
        let mut r = ring();
        let report = r.accept_all(&newer_than_mine).unwrap();
        assert_eq!((report.accepted, report.not_considered), (0, 1));
        assert!(!r.holds(NAME, 3));
    }

    #[test]
    fn the_candidate_bound_is_per_slot_and_a_slot_over_it_refuses_the_batch_whole() {
        // 256 grants in each of two slots, and the device's own grant in a third: 513 in all, and every one is looked at.
        let other_tag = PartitionTag::from_bytes([0x61; 16]);
        let mut batch: Vec<EpochGrant> = (0..MAX_CANDIDATE_GRANTS).map(junk).collect();
        batch.extend((0..MAX_CANDIDATE_GRANTS).map(|i| {
            let mut g = junk(1000 + i);
            g.tag = other_tag;
            g
        }));
        batch.push(grant_in(tag(), 9, 1, &device().public(), &k_epoch()));
        assert_eq!(batch.len(), 2 * MAX_CANDIDATE_GRANTS + 1);
        let mut r = ring();
        counters::reset();
        let report = r.accept_all(&batch).unwrap();
        assert_eq!(counters::get(), (2 * MAX_CANDIDATE_GRANTS + 1, 1));
        assert_eq!(report.accepted, 1);
        assert_eq!(report.refused.len(), 2 * MAX_CANDIDATE_GRANTS);
        assert!(r.holds(NAME, 9));
        // One more in either full slot refuses the whole batch, before any work (the device's own grant included).
        for extra_tag in [tag(), other_tag] {
            let mut over = batch.clone();
            let mut g = junk(9999);
            g.tag = extra_tag;
            over.push(g);
            let mut r = ring();
            counters::reset();
            assert_eq!(
                r.accept_all(&over).unwrap_err(),
                D1Error::TooManyCandidateGrants(256)
            );
            assert_eq!(counters::get(), (0, 0));
            assert!(!r.holds(NAME, 9));
        }
    }

    #[test]
    fn the_newest_is_tried_first_by_epoch_then_the_order_given_and_within_a_slot_by_ledger_sequence_then_the_order_given(
    ) {
        // Observed through the order of the refusals in the report, which is the order the grants were tried in. A grant
        // under a revoked certificate and one whose signature is bad are refused with different errors, so the order is
        // visible.
        let second = {
            let key = SigningKey::from_bytes(&[0x23; 32]);
            let seal = DeviceSealKey::from_bytes([0x56; 32]).public();
            let cert = StewardCert::issue(
                &root_key(),
                &crate::d1::cert::test_realm_id(),
                6,
                &key.verifying_key(),
                &seal,
            )
            .unwrap();
            StewardSigner::new(key, cert).unwrap()
        };
        let to = device().public();
        let k = k_epoch();
        let revoked = |tag: PartitionTag, epoch: u64, seq: u64| {
            EpochGrant::issue(
                &second,
                &GrantSpec {
                    tag,
                    epoch_id: epoch,
                    ledger_seq: seq,
                    ..spec()
                },
                &to,
                &k,
            )
            .unwrap()
        };
        let junk_in = |tag: PartitionTag, epoch: u64, seq: u64| {
            let mut g = grant_in(tag, epoch, seq, &to, &k);
            g.signature[0] ^= 1;
            g
        };
        let tried = |batch: &[EpochGrant]| -> Vec<D1Error> {
            let mut r = ring();
            r.add_certificate(second.cert()).unwrap();
            r.apply_revocation(&StewardCertRevocation::issue(
                &root_key(),
                &crate::d1::cert::test_realm_id(),
                6,
                7,
            ))
            .unwrap();
            r.accept_all(batch).unwrap().refused
        };
        let (bad, gone) = (|| D1Error::BadSignature, || D1Error::RevokedCertificate(6));
        // Within a slot: the higher ledger sequence first, whatever the order given; equal sequences in the order given.
        assert_eq!(
            tried(&[junk_in(tag(), 3, 10), revoked(tag(), 3, 20)]),
            [gone(), bad()]
        );
        assert_eq!(
            tried(&[revoked(tag(), 3, 20), junk_in(tag(), 3, 10)]),
            [gone(), bad()]
        );
        assert_eq!(
            tried(&[junk_in(tag(), 3, 15), revoked(tag(), 3, 15)]),
            [bad(), gone()]
        );
        assert_eq!(
            tried(&[revoked(tag(), 3, 15), junk_in(tag(), 3, 15)]),
            [gone(), bad()]
        );
        // Across slots: the higher epoch first whatever the order given; slots of one epoch in order of first appearance.
        let tag_b = PartitionTag::from_bytes([0x62; 16]);
        assert_eq!(
            tried(&[revoked(tag(), 4, 1), junk_in(tag(), 5, 1)]),
            [bad(), gone()]
        );
        assert_eq!(
            tried(&[junk_in(tag(), 5, 1), revoked(tag(), 4, 1)]),
            [bad(), gone()]
        );
        assert_eq!(
            tried(&[junk_in(tag(), 4, 1), revoked(tag_b, 4, 1)]),
            [bad(), gone()]
        );
        assert_eq!(
            tried(&[revoked(tag_b, 4, 1), junk_in(tag(), 4, 1)]),
            [gone(), bad()]
        );
        // A slot's grants stay together: slot (tag, 4) is finished before slot (tag_b, 4) starts, though the batch
        // interleaves them.
        assert_eq!(
            tried(&[
                junk_in(tag(), 4, 1),
                revoked(tag_b, 4, 1),
                revoked(tag(), 4, 0),
                junk_in(tag_b, 4, 0)
            ]),
            [bad(), gone(), gone(), bad()]
        );
    }

    #[test]
    fn a_grant_held_twice_is_one_fact_and_the_newest_provenance_stays_whatever_the_order() {
        let to = device().public();
        let k = k_epoch();
        let at = |seq: u64, gen: u32| {
            EpochGrant::issue(
                &signer(),
                &GrantSpec {
                    ledger_seq: seq,
                    gen,
                    ..spec()
                },
                &to,
                &k,
            )
            .unwrap()
        };
        let grants = [at(10, 1), at(20, 3), at(20, 5), at(15, 9)];
        for order in [[0, 1, 2, 3], [3, 2, 1, 0], [2, 0, 3, 1], [1, 3, 0, 2]] {
            let mut r = ring();
            for i in order {
                assert_eq!(r.accept(&grants[i]).unwrap(), GrantOutcome::Accepted);
                // The same grant again is accepted again and changes nothing.
                assert_eq!(r.accept(&grants[i]).unwrap(), GrantOutcome::Accepted);
            }
            // One slot, one fact: the newest by ledger sequence, then generation.
            assert_eq!(r.slots[&(tag(), 3)].facts.len(), 1, "{order:?}");
            assert_eq!(r.granted_gen(&tag(), 3), Some(5), "{order:?}");
        }
    }

    #[test]
    fn at_most_sixty_four_different_facts_are_held_for_one_epoch() {
        assert_eq!(MAX_FACTS_PER_SLOT, 64);
        let to = device().public();
        let mut r = ring();
        for i in 0..MAX_FACTS_PER_SLOT {
            let g = grant_in(
                tag(),
                3,
                1 + i as u64,
                &to,
                &KEpoch::from_bytes([i as u8 + 1; 32]),
            );
            // The first one counts; every later one disputes it.
            assert_eq!(r.accept(&g).is_ok(), i == 0, "{i}");
        }
        assert_eq!(r.slots[&(tag(), 3)].facts.len(), 64);
        let one_more = grant_in(tag(), 3, 99, &to, &KEpoch::from_bytes([0xff; 32]));
        assert!(matches!(
            r.accept(&one_more).unwrap_err(),
            D1Error::InvalidGrant(m) if m.contains("too many")
        ));
        assert_eq!(r.slots[&(tag(), 3)].facts.len(), 64);
        // A grant the keyring already holds is not a new fact, so it is not refused for the bound; it stays in dispute, as
        // do the others.
        let again = grant_in(tag(), 3, 1, &to, &KEpoch::from_bytes([1; 32]));
        assert!(r.accept(&again).is_err());
        assert_eq!(r.slots[&(tag(), 3)].facts.len(), 64);
    }
}
