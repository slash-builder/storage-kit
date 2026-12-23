//! Partition hierarchy and lazy epoch rotation (`3.1A`).
//!
//! * `person:<id>/private`, `household/<name>`, `household/stewardship` are first-class kinds with strict slugs.
//! * [`PartitionState`] is the **steward's** view: kind, current epoch, write floor and the roster of enrolled devices as
//!   X25519 *public* keys. It holds no device secret. Everything that touches `K_realm` (granting, rotating, revoking,
//!   sealing as the steward, disaster-recovery opens, export) takes `&KRealm` explicitly; a device never does.
//! * **Revocation is lazy and cryptographic**: [`PartitionState::revoke_device`] drops the device from the roster and
//!   moves to `epoch_id + 1`, returning one signed [`EpochGrant`] of the new epoch key per remaining device. The revoked
//!   device was never sent that key and cannot derive it, so it cannot open any block sealed from then on. Nothing is
//!   re-encrypted: old blocks stay readable to whoever already held their epoch key until [`rekey_block`] is run on the
//!   ones that matter.
//! * [`export_partition_bundle`] lets a departing member take `person:<id>/private` (blocks plus the epoch keys needed
//!   to read them) without `K_realm` and without touching any `household/*` partition.

use super::attest::{check_device_id, EnrolChallenge, IdentityRoster, SealKeyAttestation};
use super::block::D1Block;
use super::cert::{CertStore, StewardSigner};
use super::crypto::{aead_open, aead_seal, put_lp};
use super::error::{D1Error, D1Result};
use super::grant::{DeviceKeyring, EpochGrant, GrantSpec};
use super::keys::{derive_epoch_key_for_tag, derive_partition_tag, KEpoch, KRealm, PartitionTag};
use super::seal::DeviceSealPublic;
use super::writer::WriterKeyRegistration;
use std::collections::{BTreeMap, BTreeSet};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const MAX_SLUG_LEN: usize = 64;
/// Reserved: `household/stewardship` is its own kind, so a shared partition may not use this name.
const STEWARDSHIP: &str = "stewardship";

fn validate_slug(what: &str, s: &str) -> D1Result<()> {
    let ok_chars = s
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if s.is_empty()
        || s.len() > MAX_SLUG_LEN
        || !ok_chars
        || s.starts_with(['-', '_'])
        || s.ends_with(['-', '_'])
    {
        return Err(D1Error::InvalidPartition(format!(
            "{what} must be 1-{MAX_SLUG_LEN} chars of [a-z0-9_-], not starting or ending with - or _"
        )));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PartitionKind {
    /// `person:<id>/private`
    PersonPrivate(String),
    /// `household/<name>` (never `stewardship`)
    HouseholdShared(String),
    /// `household/stewardship`
    HouseholdStewardship,
}

impl PartitionKind {
    pub fn person_private(id: &str) -> D1Result<Self> {
        validate_slug("person id", id)?;
        Ok(Self::PersonPrivate(id.to_string()))
    }

    pub fn household_shared(name: &str) -> D1Result<Self> {
        validate_slug("household partition name", name)?;
        if name == STEWARDSHIP {
            return Err(D1Error::InvalidPartition(
                "`stewardship` is reserved for PartitionKind::HouseholdStewardship".into(),
            ));
        }
        Ok(Self::HouseholdShared(name.to_string()))
    }

    /// Canonical partition id string, used in KDF input and AEAD AAD.
    pub fn id(&self) -> String {
        match self {
            Self::PersonPrivate(p) => format!("person:{p}/private"),
            Self::HouseholdShared(n) => format!("household/{n}"),
            Self::HouseholdStewardship => format!("household/{STEWARDSHIP}"),
        }
    }

    /// Parse and validate a canonical id; `parse(k.id()) == k`.
    pub fn parse(id: &str) -> D1Result<Self> {
        if let Some(rest) = id.strip_prefix("person:") {
            let p = rest
                .strip_suffix("/private")
                .ok_or_else(|| D1Error::InvalidPartition(format!("bad person partition `{id}`")))?;
            return Self::person_private(p);
        }
        if let Some(name) = id.strip_prefix("household/") {
            return if name == STEWARDSHIP {
                Ok(Self::HouseholdStewardship)
            } else {
                Self::household_shared(name)
            };
        }
        Err(D1Error::InvalidPartition(format!(
            "unknown partition `{id}`"
        )))
    }
}

const LEDGER_MAGIC: &[u8] = b"benixos-d1 restore ledger v3\0";
const LEDGER_SIGNATURE_CONTEXT: &[u8] = b"benixos-d1 v4 restore ledger signature\0";

/// What one device's restore bookkeeping was before a change, to put back if the change cannot be stored.
struct LedgerSnapshot {
    writer_gen: Option<u32>,
    max_issued_gen: Option<u32>,
    nonces: Option<BTreeMap<[u8; 16], u64>>,
    requests: Option<usize>,
    seq: u64,
}

fn ledger_signing_bytes(realm_id: &[u8; 32], serial: u32, body: &[u8]) -> Vec<u8> {
    let mut out = LEDGER_SIGNATURE_CONTEXT.to_vec();
    out.extend_from_slice(realm_id);
    out.extend_from_slice(&serial.to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// `body || u32be(serial) || signature` under the steward's certified key.
pub(crate) fn sign_ledger(steward: &StewardSigner, mut body: Vec<u8>) -> Vec<u8> {
    let serial = steward.cert_serial();
    let signature = steward.sign(&ledger_signing_bytes(
        &steward.cert().realm_id,
        serial,
        &body,
    ));
    body.extend_from_slice(&serial.to_be_bytes());
    body.extend_from_slice(&signature);
    body
}

/// The body of a signed ledger, if the signature verifies under a certificate `certs` holds that counts.
fn verify_ledger<'a>(bytes: &'a [u8], certs: &CertStore) -> D1Result<&'a [u8]> {
    let tail = 4 + 64;
    if bytes.len() < tail {
        return Err(D1Error::InvalidRestore("restore ledger: truncated".into()));
    }
    let (body, tail) = bytes.split_at(bytes.len() - tail);
    let serial = u32::from_be_bytes(tail[..4].try_into().unwrap());
    let signature: [u8; 64] = tail[4..].try_into().unwrap();
    super::restore::verify_steward_signature(
        certs,
        serial,
        &ledger_signing_bytes(&certs.root().realm_id(), serial, body),
        &signature,
    )?;
    Ok(body)
}
/// The most devices a restore ledger lists.
pub const MAX_LEDGER_DEVICES: usize = 4096;
/// The most answered restore nonces the steward remembers for one device (across its enrolments); past it, requests from
/// the device are refused.
pub const MAX_ANSWERED_NONCES: usize = 4096;

/// The writer generation at which a steward that was told its predecessor's ledger is lost
/// ([`PartitionState::lift_after_compromise`]) starts every device: no generation of the earlier steward is below it, so a
/// device that comes back with a device root it already used is never given a generation it already used.
pub const POST_COMPROMISE_GENERATION_FLOOR: u32 = 1 << 31;

/// The steward's view of one partition: its kind, opaque tag, current epoch, write floor and enrolled devices (public
/// keys only).
#[derive(Clone, Debug)]
pub struct PartitionState {
    kind: PartitionKind,
    /// The opaque label the partition's blocks carry, derived from `K_realm` and the canonical kind at construction.
    tag: PartitionTag,
    epoch_id: u64,
    /// Revocation floor: new writes must be sealed at an epoch `>=` this. Raised to the new epoch on every revocation.
    minimum_write_epoch: u64,
    devices: BTreeMap<String, Enrolled>,
    /// The outstanding enrolment challenge of each device id: at most one. A new one replaces it and a successful
    /// enrolment consumes it. Not touched when a device leaves the roster.
    challenges: BTreeMap<String, EnrolChallenge>,
    /// Every seal public key this partition has stopped enrolling a device under, because the device re-enrolled or was
    /// revoked. A retired key is never enrolled again, so nothing a device did under it can be presented as current.
    retired_seal_keys: BTreeSet<[u8; 32]>,
    /// The highest writer generation ever issued to each device id in this partition, kept when the device leaves the
    /// roster: a restore grant is above all of them.
    max_issued_gen: BTreeMap<String, u32>,
    /// The restore nonces already answered, per device id: a request is answered once. Kept across re-enrolment, so that a
    /// request that was answered cannot be answered again.
    restore_nonces: BTreeMap<String, BTreeMap<[u8; 16], u64>>,
    /// The number the next answered restore request gets: nonces are dropped oldest first past [`MAX_ANSWERED_NONCES`].
    restore_seq: u64,
    /// How many restore requests were answered for each device id since it was last enrolled: the cap of
    /// [`MAX_RESTORE_REQUESTS`](super::restore::MAX_RESTORE_REQUESTS) is per enrolment.
    restore_requests: BTreeMap<String, usize>,
    /// Whether this state may issue restore grants and bump generations: a state made by [`PartitionState::new`] may; a
    /// [`PartitionState::successor`] may not until it has loaded a restore ledger or been told, after a compromise, that
    /// the ledger is lost.
    grants_open: bool,
    /// The partition has rotated since this state was made (only a successor looks at it).
    rotated: bool,
    /// The lowest next answer number the restore ledger may be at before this state issues anything: the highest one that
    /// was published, as the caller read it ([`PartitionState::require_restore_seq_at_least`]).
    published_restore_seq: u64,
    /// The writer generation a device starts at when it is enrolled or re-enrolled: 0, or
    /// [`POST_COMPROMISE_GENERATION_FLOOR`] once the refusal of a successor was lifted after a compromise (or a ledger
    /// holding generations at or above it was loaded).
    generation_floor: u32,
}

/// One enrolled device as the steward sees it: its seal public key and the writer generation assigned to it for this
/// partition (delivered inside each of its grants).
#[derive(Clone, Debug)]
struct Enrolled {
    public: DeviceSealPublic,
    writer_gen: u32,
    /// Enrolled after the partition rotated since this state was made as a successor (see [`PartitionState::successor`]).
    after_rotation: bool,
}

/// The result of moving a partition to a new epoch: the epoch, and one signed grant of its key per device that is still
/// enrolled. A device never listed here gets nothing for this epoch.
///
/// `grants` is ordered by [`EpochGrant::publication_key`], not by device: a grant names no device, and neither does its
/// position. Publish them in this order, or as one batch, so that whatever records the order they were written in
/// (an object store's modification times, say) records this order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RotationGrants {
    pub epoch_id: u64,
    pub grants: Vec<EpochGrant>,
}

impl PartitionState {
    /// A new partition at epoch 1. The steward constructs it: the tag is a keyed function of `K_realm`, so it cannot be
    /// computed without the realm key. A `kind` that is not canonical is [`D1Error::InvalidPartition`].
    pub fn new(realm: &KRealm, kind: PartitionKind) -> D1Result<Self> {
        let tag = derive_partition_tag(realm, &kind)?;
        Ok(Self {
            kind,
            tag,
            epoch_id: 1,
            minimum_write_epoch: 1,
            devices: BTreeMap::new(),
            challenges: BTreeMap::new(),
            retired_seal_keys: BTreeSet::new(),
            max_issued_gen: BTreeMap::new(),
            restore_nonces: BTreeMap::new(),
            restore_seq: 0,
            restore_requests: BTreeMap::new(),
            grants_open: true,
            rotated: false,
            published_restore_seq: 0,
            generation_floor: 0,
        })
    }

    /// The partition's state for a **steward that replaces another** (or that is rebuilt): as [`PartitionState::new`],
    /// but it issues **no restore grant and no generation** ([`D1Error::StewardNotInitialised`]) until one of two things
    /// has happened:
    /// * it has loaded the restore ledger the previous steward stored ([`PartitionState::import_restore_ledger`] or
    ///   [`PartitionState::merge_restore_ledger`]): the **planned replacement**, done while both certificates count; or
    /// * the operator says the ledger is lost ([`PartitionState::lift_after_compromise`]), which is accepted only after the
    ///   partition has rotated and every device now in the roster was enrolled after that rotation (new seal key, new
    ///   device root), so no generation of the old keys can be issued twice.
    ///
    /// An empty successor therefore cannot issue a generation by mistake.
    ///
    /// [`PartitionState::new`] is for the **first** steward of a partition: it issues at once. A steward that replaces
    /// another, or is rebuilt, must be made with this function; the crate cannot tell the two apart.
    pub fn successor(realm: &KRealm, kind: PartitionKind) -> D1Result<Self> {
        let mut state = Self::new(realm, kind)?;
        state.grants_open = false;
        Ok(state)
    }

    /// Sign a restore ledger body written by hand, for tests and conformance code (behind the `test-support` feature): the
    /// layout checks and bounds of an import can then be exercised with bodies of any shape. A steward signs a ledger only
    /// through [`PartitionState::export_restore_ledger`].
    #[cfg(any(test, feature = "test-support"))]
    pub fn sign_restore_ledger_for_tests(steward: &StewardSigner, body: Vec<u8>) -> Vec<u8> {
        sign_ledger(steward, body)
    }

    /// Whether this state may issue restore grants and bump generations (see [`PartitionState::successor`]).
    pub fn grants_open(&self) -> bool {
        self.grants_open
    }

    /// The number the next answered restore request gets (the ledger's sequence). A steward that knows a published value
    /// for it ([`PartitionState::require_restore_seq_at_least`]) can refuse to grant while its own is behind.
    pub fn restore_seq(&self) -> u64 {
        self.restore_seq
    }

    /// Record the highest next-answer number the caller has seen published for this partition's restore ledger (nothing in
    /// this crate publishes it; see the module documentation of [`super::restore`]). While this state's own
    /// [`PartitionState::restore_seq`] is lower, it issues nothing ([`D1Error::LedgerBehind`]). It only goes up.
    pub fn require_restore_seq_at_least(&mut self, published: u64) {
        self.published_restore_seq = self.published_restore_seq.max(published);
    }

    /// The operator's statement, after a compromise, that the previous steward's restore ledger is lost: lifts the
    /// refusal of a [`PartitionState::successor`]. Refused ([`D1Error::StewardNotInitialised`], nothing changes) unless the
    /// partition has rotated since this state was made and every device in the roster was enrolled after that
    /// rotation.
    ///
    /// The condition cannot show that a device drew a new device root: the steward never sees one. So once lifted, the
    /// state starts every device at [`POST_COMPROMISE_GENERATION_FLOOR`] (the devices already in the roster are raised to
    /// it, later enrolments start at it), and a restore grant is above it. A generation of the earlier steward is below
    /// the floor, so a device that returns with a root it used before is not given a generation it used before. The
    /// device-side duty to draw a new root at every enrolment stays.
    pub fn lift_after_compromise(&mut self) -> D1Result<()> {
        if self.grants_open {
            return Ok(());
        }
        if !self.rotated || self.devices.values().any(|e| !e.after_rotation) {
            return Err(D1Error::StewardNotInitialised);
        }
        self.grants_open = true;
        self.generation_floor = POST_COMPROMISE_GENERATION_FLOOR;
        for (id, e) in &mut self.devices {
            e.writer_gen = e.writer_gen.max(POST_COMPROMISE_GENERATION_FLOOR);
            let issued = self.max_issued_gen.entry(id.clone()).or_insert(0);
            *issued = (*issued).max(POST_COMPROMISE_GENERATION_FLOOR);
        }
        Ok(())
    }

    /// The refusal of a grant or a bump by a state that is not initialised, or whose ledger is behind what was published.
    fn check_may_issue(&self) -> D1Result<()> {
        if !self.grants_open {
            return Err(D1Error::StewardNotInitialised);
        }
        if self.restore_seq < self.published_restore_seq {
            return Err(D1Error::LedgerBehind {
                loaded: self.restore_seq,
                published: self.published_restore_seq,
            });
        }
        Ok(())
    }

    /// The opaque tag this partition's blocks carry.
    pub fn tag(&self) -> &PartitionTag {
        &self.tag
    }

    /// The lowest epoch a *new write* may be sealed at. Reads of older blocks are unaffected.
    pub fn minimum_write_epoch(&self) -> u64 {
        self.minimum_write_epoch
    }

    pub fn kind(&self) -> &PartitionKind {
        &self.kind
    }
    pub fn id(&self) -> String {
        self.kind.id()
    }
    pub fn epoch_id(&self) -> u64 {
        self.epoch_id
    }
    pub fn is_enrolled(&self, device_id: &str) -> bool {
        self.devices.contains_key(device_id)
    }

    /// Issue the challenge a device must answer to enrol: 128 random bits from the operating system's generator, which the
    /// device's [`SealKeyAttestation`] must carry. A device id has at most one outstanding challenge in this partition:
    /// issuing a new one replaces the previous one, answered or not, and a successful enrolment consumes it. Only a device
    /// id `roster` lists gets one, so the steward's state is bounded by the roster. The challenge is this partition's own
    /// (the attestation names the partition's tag as well), and a revocation does not clear it. This is the steward's side
    /// of the freshness rule in [`super::attest`]; it reads no clock.
    ///
    /// The service that exposes this must authenticate the caller as the device: anyone who can ask replaces the
    /// outstanding challenge.
    pub fn issue_enrol_challenge(
        &mut self,
        roster: &dyn IdentityRoster,
        device_id: &str,
    ) -> D1Result<EnrolChallenge> {
        check_device_id(device_id)?;
        if roster.identity_key(device_id).is_none() {
            return Err(D1Error::KeyMissing(device_id.to_string()));
        }
        let challenge = super::crypto::random_array::<{ super::attest::ENROL_CHALLENGE_LEN }>()?;
        self.challenges.insert(device_id.to_string(), challenge);
        Ok(challenge)
    }

    /// Everything enrolment checks, in order, without changing anything: the roster lists the attestation's identity key for
    /// `device_id`, `challenge` is the one outstanding for `device_id`, the seal key has not been retired, and the
    /// attestation is the identity key's valid signature over this realm, this partition, this device id, that challenge and `public`
    /// (which must be a seal key HPKE can use, in its one canonical encoding, so a key that would make every later
    /// rotation fail is refused here and not at the worst moment).
    fn check_enrolment(
        &self,
        steward: &StewardSigner,
        roster: &dyn IdentityRoster,
        device_id: &str,
        challenge: &EnrolChallenge,
        public: &DeviceSealPublic,
        attestation: &SealKeyAttestation,
    ) -> D1Result<()> {
        if roster.identity_key(device_id) != Some(attestation.identity_pub) {
            return Err(D1Error::InvalidKey(format!(
                "the realm does not list this identity key for device `{device_id}`"
            )));
        }
        match self.challenges.get(device_id) {
            Some(outstanding) if outstanding == challenge => {}
            _ => return Err(D1Error::StaleEnrolmentChallenge),
        }
        if self.retired_seal_keys.contains(public.as_bytes()) {
            return Err(D1Error::SealKeyRetired);
        }
        // One seal key identifies one device: it may not be enrolled under a second id.
        if self
            .devices
            .iter()
            .any(|(id, e)| id != device_id && e.public == *public)
        {
            return Err(D1Error::SealKeyInUse);
        }
        // This also checks that `public` is a usable, canonical seal key.
        attestation.verify(
            &steward.cert().realm_id,
            &self.tag,
            device_id,
            challenge,
            public,
        )
    }

    /// A successful enrolment consumes the device's outstanding challenge.
    fn use_challenge(&mut self, device_id: &str) {
        self.challenges.remove(device_id);
    }

    /// Enrol a new device by its X25519 public key, **attested** by the device's identity key for this device id and for
    /// the `challenge` the steward has outstanding for it ([`PartitionState::issue_enrol_challenge`]). Enrolment grants nothing
    /// and does not rotate the epoch: follow it with [`PartitionState::grant_epoch`] for each epoch the device should
    /// hold. The device starts at writer generation 0.
    ///
    /// A device id that is already enrolled is [`D1Error::AlreadyEnrolled`]: a device that was wiped and comes back is a
    /// new roster entry ([`PartitionState::re_enroll`]), and one that was revoked is enrolled afresh, under a seal key it
    /// never used before.
    ///
    /// Refused, with nothing changed (a refusal does not use up the challenge), unless
    /// * `roster` lists exactly `attestation.identity_pub` as the identity key of `device_id`,
    /// * `challenge` is the one outstanding for `device_id` (a newer one replaces it, and enrolment consumes it),
    /// * `public` is not a seal key this partition has retired, and is not already enrolled under another device id,
    /// * the attestation is the identity key's valid signature over this realm, this partition, this device id, that challenge and this
    ///   `public` key, and
    /// * `public` is a seal key HPKE can use, in its one canonical encoding.
    pub fn enroll(
        &mut self,
        steward: &StewardSigner,
        roster: &dyn IdentityRoster,
        device_id: &str,
        challenge: &EnrolChallenge,
        public: DeviceSealPublic,
        attestation: &SealKeyAttestation,
    ) -> D1Result<()> {
        if self.devices.contains_key(device_id) {
            return Err(D1Error::AlreadyEnrolled(device_id.to_string()));
        }
        self.check_enrolment(steward, roster, device_id, challenge, &public, attestation)?;
        self.insert_enrolled(device_id, public)?;
        self.use_challenge(device_id);
        Ok(())
    }

    /// Re-enrol a device that is enrolled: it was wiped, or restarted from nothing, and comes back with a **new** seal key
    /// (the device draws a new device root with it, [`super::device::DeviceSecrets::re_enrolled`]). The old entry is
    /// replaced by a new one at writer generation 0, and the old seal key is retired for good. A registration or grant
    /// made for the old entry (it names the old seal key and generation) no longer fits the new one.
    ///
    /// The same checks as [`PartitionState::enroll`], and the device must be enrolled ([`D1Error::KeyMissing`]). Nothing
    /// changes on a refusal.
    pub fn re_enroll(
        &mut self,
        steward: &StewardSigner,
        roster: &dyn IdentityRoster,
        device_id: &str,
        challenge: &EnrolChallenge,
        public: DeviceSealPublic,
        attestation: &SealKeyAttestation,
    ) -> D1Result<()> {
        let old = self
            .devices
            .get(device_id)
            .ok_or_else(|| D1Error::KeyMissing(device_id.to_string()))?
            .public;
        if old == public {
            return Err(D1Error::SealKeyRetired);
        }
        self.check_enrolment(steward, roster, device_id, challenge, &public, attestation)?;
        self.retired_seal_keys.insert(*old.as_bytes());
        self.devices.insert(
            device_id.to_string(),
            Enrolled {
                public,
                writer_gen: self.generation_floor,
                after_rotation: self.rotated,
            },
        );
        self.restore_requests.remove(device_id);
        self.use_challenge(device_id);
        Ok(())
    }

    /// Check a writer-key registration against this partition's roster: the device is enrolled, the registration is for this
    /// partition, names the seal key the device is enrolled under and the writer generation the steward assigned it, and
    /// both signatures verify (the identity signature under the key `roster` lists for the device). Returns the writer
    /// public key the registration proposes. This does not list anything and keeps no record of registered keys.
    pub fn verify_registration(
        &self,
        steward: &StewardSigner,
        roster: &dyn IdentityRoster,
        device_id: &str,
        registration: &WriterKeyRegistration,
    ) -> D1Result<ed25519_dalek::VerifyingKey> {
        let enrolled = self
            .devices
            .get(device_id)
            .ok_or_else(|| D1Error::KeyMissing(device_id.to_string()))?;
        let identity = roster
            .identity_key(device_id)
            .ok_or_else(|| D1Error::KeyMissing(device_id.to_string()))?;
        if registration.tag != self.tag {
            return Err(D1Error::InvalidPartition(format!(
                "registration is for tag {}, not {}",
                registration.tag, self.tag
            )));
        }
        if registration.device_seal_pub != enrolled.public {
            return Err(D1Error::InvalidKey(
                "registration names a seal key the device is not enrolled under".into(),
            ));
        }
        if registration.gen != enrolled.writer_gen {
            return Err(D1Error::InvalidKey(
                "registration is not for the writer generation the steward assigned".into(),
            ));
        }
        registration.verify(&steward.cert().realm_id, &identity)
    }

    /// The part of enrolment that follows the checks.
    fn insert_enrolled(&mut self, device_id: &str, public: DeviceSealPublic) -> D1Result<()> {
        check_device_id(device_id)?;
        if !self.devices.contains_key(device_id) && self.devices.len() >= super::block::MAX_DEVICES
        {
            return Err(D1Error::TooManyDevices(super::block::MAX_DEVICES));
        }
        // A device that is not enrolled starts at the generation floor (`re_enroll` starts a replacement entry there too).
        let writer_gen = self
            .devices
            .get(device_id)
            .map_or(self.generation_floor, |e| e.writer_gen);
        self.devices.insert(
            device_id.to_string(),
            Enrolled {
                public,
                writer_gen,
                after_rotation: self.rotated,
            },
        );
        self.restore_requests.remove(device_id);
        Ok(())
    }

    /// Enrol without an attestation, for unit tests of the parts that follow enrolment.
    #[cfg(test)]
    pub(crate) fn enroll_unattested(
        &mut self,
        device_id: &str,
        public: DeviceSealPublic,
    ) -> D1Result<()> {
        self.insert_enrolled(device_id, public)
    }

    /// The writer generation assigned to an enrolled device for this partition (0 when first enrolled).
    pub fn writer_gen(&self, device_id: &str) -> Option<u32> {
        self.devices.get(device_id).map(|e| e.writer_gen)
    }

    /// Assign the next writer generation to an enrolled device (it is delivered in that device's next grants) and return
    /// it. Overflow, or a device that is not enrolled, changes nothing. Crate-private: it changes memory only, and a
    /// steward must store the restore ledger before the generation is delivered, which
    /// [`PartitionState::bump_writer_gen_persisted`] does.
    pub(crate) fn bump_writer_gen(&mut self, device_id: &str) -> D1Result<u32> {
        let entry = self
            .devices
            .get_mut(device_id)
            .ok_or_else(|| D1Error::KeyMissing(device_id.to_string()))?;
        entry.writer_gen = entry
            .writer_gen
            .checked_add(1)
            .ok_or_else(|| D1Error::InvalidKey("writer generation counter is exhausted".into()))?;
        let gen = entry.writer_gen;
        let issued = self
            .max_issued_gen
            .entry(device_id.to_string())
            .or_insert(0);
        *issued = (*issued).max(gen);
        Ok(gen)
    }

    /// Answer a restored device's request for a new writer generation in this partition ([`super::restore`]). Steward only
    /// (it needs the certified signer). The request is refused, with nothing changed, unless
    ///
    /// * it is for this partition and `device_id` is enrolled in it;
    /// * `roster` lists an identity key for the device and the request's signature verifies strictly under it for this realm;
    /// * its nonce has not been answered before (a request is answered once), and fewer than
    ///   [`MAX_RESTORE_REQUESTS`](super::restore::MAX_RESTORE_REQUESTS) have been answered for the device.
    ///
    /// The generation granted is **above every generation ever issued to that device in this partition** (the current one
    /// and the highest ever, which survives the device leaving the roster); it becomes the device's current generation, so
    /// the grants the steward issues from now on carry it. The grant is sealed to the seal key the device enrolled, with the
    /// request's nonce.
    ///
    /// **The grant is returned only after `persist_ledger` has stored the new restore ledger** ([`PartitionState::
    /// export_restore_ledger`], signed): it is called with the bytes to store and must make them durable. If it fails, the
    /// error is returned, **nothing is changed** (the generation, the answered nonce and the count are as they were) and no
    /// grant leaves, so a steward rebuilt from what it stored never issues a generation twice.
    pub fn issue_restore_grant(
        &mut self,
        steward: &StewardSigner,
        roster: &dyn IdentityRoster,
        request: &super::restore::RestoreRequest,
        ledger_seq: u64,
        persist_ledger: impl FnOnce(&[u8]) -> D1Result<()>,
    ) -> D1Result<super::restore::RestoreGrant> {
        self.check_may_issue()?;
        if request.tag != self.tag {
            return Err(D1Error::InvalidPartition(
                "the restore request is for another partition".into(),
            ));
        }
        let device_id = request.device_id.as_str();
        let enrolled = self
            .devices
            .get(device_id)
            .ok_or_else(|| D1Error::KeyMissing(device_id.to_string()))?;
        let identity = roster
            .identity_key(device_id)
            .ok_or_else(|| D1Error::KeyMissing(device_id.to_string()))?;
        request.verify(&steward.cert().realm_id, &identity)?;
        let answered = self.restore_nonces.get(device_id);
        if answered.is_some_and(|n| n.contains_key(&request.nonce)) {
            return Err(D1Error::RestoreRefused(
                "this request was answered already".into(),
            ));
        }
        if self.restore_requests.get(device_id).copied().unwrap_or(0)
            >= super::restore::MAX_RESTORE_REQUESTS
            || answered.is_some_and(|n| n.len() >= MAX_ANSWERED_NONCES)
        {
            return Err(D1Error::RestoreRefused(
                "too many restores for this device".into(),
            ));
        }
        let ever = self.max_issued_gen.get(device_id).copied().unwrap_or(0);
        let gen = enrolled
            .writer_gen
            .max(ever)
            .checked_add(1)
            .ok_or_else(|| D1Error::InvalidKey("writer generation counter is exhausted".into()))?;
        let grant = super::restore::RestoreGrant::issue(
            steward,
            &self.tag,
            ledger_seq,
            &enrolled.public,
            &request.nonce,
            gen,
        )?;
        // Everything that could refuse has passed. The assignment, the answered nonce and the count are recorded together,
        // stored, and undone if they cannot be stored.
        let before = self.ledger_snapshot(device_id);
        if let Some(e) = self.devices.get_mut(device_id) {
            e.writer_gen = gen;
        }
        self.max_issued_gen.insert(device_id.to_string(), gen);
        let seq = self.restore_seq;
        self.restore_seq += 1;
        self.restore_nonces
            .entry(device_id.to_string())
            .or_default()
            .insert(request.nonce, seq);
        *self
            .restore_requests
            .entry(device_id.to_string())
            .or_insert(0) += 1;
        if let Err(e) = persist_ledger(&self.export_restore_ledger(steward)) {
            self.ledger_restore(device_id, before);
            return Err(e);
        }
        Ok(grant)
    }

    /// What `issue_restore_grant` and `bump_writer_gen_persisted` change for one device, to put back.
    fn ledger_snapshot(&self, device_id: &str) -> LedgerSnapshot {
        LedgerSnapshot {
            writer_gen: self.devices.get(device_id).map(|e| e.writer_gen),
            max_issued_gen: self.max_issued_gen.get(device_id).copied(),
            nonces: self.restore_nonces.get(device_id).cloned(),
            requests: self.restore_requests.get(device_id).copied(),
            seq: self.restore_seq,
        }
    }

    fn ledger_restore(&mut self, device_id: &str, s: LedgerSnapshot) {
        if let (Some(e), Some(g)) = (self.devices.get_mut(device_id), s.writer_gen) {
            e.writer_gen = g;
        }
        fn put<T>(map: &mut BTreeMap<String, T>, id: &str, v: Option<T>) {
            match v {
                Some(v) => {
                    map.insert(id.to_string(), v);
                }
                None => {
                    map.remove(id);
                }
            }
        }
        put(&mut self.max_issued_gen, device_id, s.max_issued_gen);
        put(&mut self.restore_nonces, device_id, s.nonces);
        put(&mut self.restore_requests, device_id, s.requests);
        self.restore_seq = s.seq;
    }

    /// Assign the next writer generation to an enrolled device (it is delivered in that device's next grants) and return
    /// it, **stored**: `persist_ledger` is called with the signed restore ledger that includes the new generation, and the
    /// bump is undone (nothing changes) if it fails. When to bump is the steward's policy. This is the only public way to
    /// bump, so a generation is never delivered that the stored ledger does not hold.
    pub fn bump_writer_gen_persisted(
        &mut self,
        device_id: &str,
        steward: &StewardSigner,
        persist_ledger: impl FnOnce(&[u8]) -> D1Result<()>,
    ) -> D1Result<u32> {
        self.check_may_issue()?;
        let before = self.ledger_snapshot(device_id);
        let gen = self.bump_writer_gen(device_id)?;
        if let Err(e) = persist_ledger(&self.export_restore_ledger(steward)) {
            self.ledger_restore(device_id, before);
            return Err(e);
        }
        Ok(gen)
    }

    /// The writer generations of `device_id` that are **retired**: every generation below the one returned (the device's
    /// current one). A writer-key registration for a retired generation is refused ([`PartitionState::verify_registration`]),
    /// and the steward removes the retired generations' keys from the writer lists at the next rotation
    /// ([`super::head::CasMutableStore::remove_writer`]). A restore grant retires the generation the device had until then,
    /// at the moment it is issued. `None` if the device is not enrolled.
    pub fn retired_below(&self, device_id: &str) -> Option<u32> {
        self.writer_gen(device_id)
    }

    /// What the steward must keep durable for restore grants: for each device the highest generation ever issued to it, how
    /// many requests were answered since it was enrolled, and every answered nonce with the order it was answered in. A
    /// steward that is rebuilt and loads it answers each request once and issues generations above every one issued.
    /// [`PartitionState::issue_restore_grant`] stores it before it returns a grant. The roster itself has no byte form yet:
    /// this is the smallest durable form of the part restore depends on, loaded with
    /// [`PartitionState::import_restore_ledger`].
    ///
    /// The ledger is **signed by the steward's certified key** (the body, then `u32be(cert serial) || Ed25519 signature`),
    /// so a ledger edited by anyone who does not hold that key is refused on import. What a signature cannot show is that a
    /// whole file is the *latest* one: a steward that is handed an older, validly signed ledger when it holds none has no
    /// way to know it is old (a known 0.3 limit; the planned remedy is a monotonic counter kept in the sealed stewardship
    /// partition, see [`super::restore`]). Two defences remain: the ledger is stored before each grant leaves
    /// ([`PartitionState::issue_restore_grant`]), and an import into a state that already holds entries refuses a ledger
    /// that lost any of them.
    ///
    /// ```text
    /// body = magic "benixos-d1 restore ledger v3\0" || tag(16) || u64be(next answer number)
    ///   || u32be(generation floor: 0, or `POST_COMPROMISE_GENERATION_FLOOR`) || u32be(n) ||
    ///   n x ( lp(device_id) || u32be(max issued gen) || u32be(requests since enrolment)
    ///         || u32be(k) || k x ( nonce(16) || u64be(answer number) ) )   (devices ascending, nonces ascending)
    /// ledger = body || u32be(certificate serial) || signature(64)
    /// ```
    pub fn export_restore_ledger(&self, steward: &StewardSigner) -> Vec<u8> {
        let ids: BTreeSet<&String> = self
            .max_issued_gen
            .keys()
            .chain(self.restore_nonces.keys())
            .chain(self.restore_requests.keys())
            .collect();
        let mut out = LEDGER_MAGIC.to_vec();
        out.extend_from_slice(self.tag.as_bytes());
        out.extend_from_slice(&self.restore_seq.to_be_bytes());
        out.extend_from_slice(&self.generation_floor.to_be_bytes());
        out.extend_from_slice(&(ids.len() as u32).to_be_bytes());
        for id in ids {
            super::crypto::put_lp(&mut out, id.as_bytes());
            out.extend_from_slice(
                &self
                    .max_issued_gen
                    .get(id)
                    .copied()
                    .unwrap_or(0)
                    .to_be_bytes(),
            );
            out.extend_from_slice(
                &(self.restore_requests.get(id).copied().unwrap_or(0) as u32).to_be_bytes(),
            );
            let nonces = self.restore_nonces.get(id);
            out.extend_from_slice(&(nonces.map_or(0, |n| n.len()) as u32).to_be_bytes());
            for (n, seq) in nonces.into_iter().flatten() {
                out.extend_from_slice(n);
                out.extend_from_slice(&seq.to_be_bytes());
            }
        }
        sign_ledger(steward, out)
    }

    /// Load what [`PartitionState::export_restore_ledger`] wrote into this state. Strict: the steward's signature under a
    /// certificate `certs` holds and counts, the exact layout, this partition's tag, valid device ids in ascending order,
    /// nonces in ascending order, at most [`MAX_LEDGER_DEVICES`] devices, [`MAX_ANSWERED_NONCES`] nonces and
    /// [`MAX_RESTORE_REQUESTS`](super::restore::MAX_RESTORE_REQUESTS) requests for one. **A ledger that lost entries
    /// relative to what is loaded is refused**: a device this state holds that it omits, a lower generation, or a nonce it
    /// omits (other than the oldest ones, which a ledger at the bound drops to make room). What it keeps is merged (the
    /// larger generation and count, the union of nonces, the oldest dropped past the bound, so what is exported always
    /// loads). Anything refused changes nothing.
    pub fn import_restore_ledger(&mut self, bytes: &[u8], certs: &CertStore) -> D1Result<()> {
        self.load_ledger(bytes, certs, true)
    }

    /// Join another steward's restore ledger into this state: the larger generation and count, the union of answered
    /// nonces (the oldest dropped past the bound), the larger next answer number. Unlike
    /// [`PartitionState::import_restore_ledger`] it does **not** refuse a ledger that lacks what this state holds, because
    /// two steward instances that both answered requests hold ledgers that each lack the other's entries; the join keeps both
    /// and never lowers anything, so merging an older ledger changes nothing. Do it **before either instance issues
    /// another grant**. The signature, the layout and the bounds are checked as for an import, and a state that is not
    /// initialised ([`PartitionState::successor`]) is initialised by it, as by an import.
    pub fn merge_restore_ledger(&mut self, bytes: &[u8], certs: &CertStore) -> D1Result<()> {
        self.load_ledger(bytes, certs, false)
    }

    fn load_ledger(&mut self, bytes: &[u8], certs: &CertStore, strict: bool) -> D1Result<()> {
        use super::crypto::Reader;
        let bad = |what: &str| D1Error::InvalidRestore(format!("restore ledger: {what}"));
        let body = verify_ledger(bytes, certs)?;
        let mut r = Reader::new(body);
        if r.take(LEDGER_MAGIC.len()).map_err(|_| bad("truncated"))? != LEDGER_MAGIC {
            return Err(bad("an unknown magic or version"));
        }
        if r.array::<{ super::keys::PARTITION_TAG_LEN }>()
            .map_err(|_| bad("truncated"))?
            != *self.tag.as_bytes()
        {
            return Err(D1Error::InvalidPartition(
                "the restore ledger is for another partition".into(),
            ));
        }
        let next_seq = r.u64().map_err(|_| bad("truncated"))?;
        let floor = r.u32().map_err(|_| bad("truncated"))?;
        if floor != 0 && floor != POST_COMPROMISE_GENERATION_FLOOR {
            return Err(bad("an unknown generation floor"));
        }
        let n = r.u32().map_err(|_| bad("truncated"))? as usize;
        if n > MAX_LEDGER_DEVICES {
            return Err(bad("too many devices"));
        }
        let mut gens = BTreeMap::new();
        let mut counts = BTreeMap::new();
        let mut nonces: BTreeMap<String, BTreeMap<[u8; 16], u64>> = BTreeMap::new();
        let mut previous: Option<String> = None;
        for _ in 0..n {
            let id = std::str::from_utf8(
                r.lp(super::block::MAX_DEVICE_ID_LEN)
                    .map_err(|_| bad("truncated"))?,
            )
            .map_err(|_| bad("a device id that is not UTF-8"))?
            .to_string();
            check_device_id(&id)?;
            if previous.as_ref().is_some_and(|p| *p >= id) {
                return Err(bad("devices out of order or twice"));
            }
            let gen = r.u32().map_err(|_| bad("truncated"))?;
            let count = r.u32().map_err(|_| bad("truncated"))? as usize;
            let k = r.u32().map_err(|_| bad("truncated"))? as usize;
            if k > MAX_ANSWERED_NONCES || count > super::restore::MAX_RESTORE_REQUESTS {
                return Err(bad("too many requests"));
            }
            let mut set = BTreeMap::new();
            let mut last: Option<[u8; 16]> = None;
            for _ in 0..k {
                let nonce = r.array::<16>().map_err(|_| bad("truncated"))?;
                let seq = r.u64().map_err(|_| bad("truncated"))?;
                if last.is_some_and(|l| l >= nonce) {
                    return Err(bad("nonces out of order or twice"));
                }
                if seq >= next_seq {
                    return Err(bad("an answer number that is not below the next one"));
                }
                last = Some(nonce);
                set.insert(nonce, seq);
            }
            previous = Some(id.clone());
            gens.insert(id.clone(), gen);
            counts.insert(id.clone(), count);
            nonces.insert(id, set);
        }
        r.finish().map_err(|_| bad("trailing bytes"))?;
        if strict {
            self.check_ledger_keeps_what_is_loaded(&gens, &nonces)?;
        }
        for (id, gen) in gens {
            let e = self.max_issued_gen.entry(id).or_insert(0);
            *e = (*e).max(gen);
        }
        for (id, count) in counts {
            let e = self.restore_requests.entry(id).or_insert(0);
            *e = (*e).max(count);
        }
        for (id, set) in nonces {
            let held = self.restore_nonces.entry(id).or_default();
            held.extend(set);
            // Past the bound the oldest answers go, so that what is exported always loads.
            while held.len() > MAX_ANSWERED_NONCES {
                let oldest = held.iter().min_by_key(|(_, s)| **s).map(|(n, _)| *n);
                match oldest {
                    Some(n) => held.remove(&n),
                    None => break,
                };
            }
        }
        self.restore_seq = self.restore_seq.max(next_seq);
        self.generation_floor = self.generation_floor.max(floor);
        self.grants_open = true;
        Ok(())
    }

    /// The refusal of a ledger that lost entries relative to what this state holds (see
    /// [`PartitionState::import_restore_ledger`]).
    fn check_ledger_keeps_what_is_loaded(
        &self,
        gens: &BTreeMap<String, u32>,
        nonces: &BTreeMap<String, BTreeMap<[u8; 16], u64>>,
    ) -> D1Result<()> {
        let lost =
            |what: String| D1Error::InvalidRestore(format!("restore ledger lost entries: {what}"));
        let ids: BTreeSet<&String> = self
            .max_issued_gen
            .keys()
            .chain(self.restore_nonces.keys())
            .collect();
        for id in ids {
            let loaded_gen = self.max_issued_gen.get(id).copied().unwrap_or(0);
            let loaded = self.restore_nonces.get(id);
            if loaded_gen == 0 && loaded.is_none_or(BTreeMap::is_empty) {
                continue;
            }
            let Some(kept_gen) = gens.get(id) else {
                return Err(lost(format!("a device ({id}) is missing")));
            };
            if *kept_gen < loaded_gen {
                return Err(lost(format!("the generation of {id} is lower")));
            }
            let kept = nonces.get(id);
            let full = kept.is_some_and(|k| k.len() >= MAX_ANSWERED_NONCES);
            let oldest_kept = kept.and_then(|k| k.values().min().copied());
            for (nonce, seq) in loaded.into_iter().flatten() {
                if kept.is_some_and(|k| k.contains_key(nonce)) {
                    continue;
                }
                // The ledger may omit the oldest answers when it is at the bound, and no others.
                if !(full && oldest_kept.is_some_and(|o| *seq < o)) {
                    return Err(lost(format!("an answered nonce of {id} is missing")));
                }
            }
        }
        Ok(())
    }

    /// Grant an enrolled device the key for `epoch_id` (`1..=` the current epoch), issued under ledger sequence
    /// `ledger_seq`. Steward only: it needs `K_realm` and the certified steward signer. A device that is not enrolled
    /// (never was, or was revoked) is refused.
    pub fn grant_epoch(
        &self,
        realm: &KRealm,
        steward: &StewardSigner,
        ledger_seq: u64,
        device_id: &str,
        epoch_id: u64,
    ) -> D1Result<EpochGrant> {
        let enrolled = self
            .devices
            .get(device_id)
            .ok_or_else(|| D1Error::KeyMissing(device_id.to_string()))?;
        if epoch_id == 0 || epoch_id > self.epoch_id {
            return Err(D1Error::InvalidKey(format!(
                "epoch {epoch_id} is outside 1..={}",
                self.epoch_id
            )));
        }
        let id = self.id();
        let k = derive_epoch_key_for_tag(realm, &self.tag, epoch_id);
        EpochGrant::issue(
            steward,
            &self.spec(&id, epoch_id, ledger_seq, enrolled.writer_gen),
            &enrolled.public,
            &k,
        )
    }

    fn spec<'a>(&self, id: &'a str, epoch_id: u64, ledger_seq: u64, gen: u32) -> GrantSpec<'a> {
        GrantSpec {
            tag: self.tag,
            partition: id,
            epoch_id,
            ledger_seq,
            gen,
        }
    }

    /// Move to `epoch_id + 1` and grant its key to every enrolled device (key rotation without a revocation; the write
    /// floor is unchanged). Nothing changes if any grant fails or the epoch counter is exhausted.
    pub fn rotate(
        &mut self,
        realm: &KRealm,
        steward: &StewardSigner,
        ledger_seq: u64,
    ) -> D1Result<RotationGrants> {
        self.advance(realm, steward, ledger_seq, None)
    }

    /// Revoke a device: remove it from the roster and move to `epoch_id + 1`, raising the minimum write epoch to match
    /// (`3.1A`). The returned grants cover the devices that remain; the revoked device receives nothing, so it cannot open
    /// any block sealed at the new epoch, while the epochs it already holds stay readable to it. Fails with
    /// [`D1Error::EpochOverflow`] (changing nothing) if the epoch counter is exhausted. To also cut the device's
    /// *signing* authority, the steward also issues the [`WriterList`](super::writer_list::WriterList) for the new epoch
    /// without the device's writer keys: epoch rotation alone does not stop a still-listed signing key.
    pub fn revoke_device(
        &mut self,
        realm: &KRealm,
        steward: &StewardSigner,
        ledger_seq: u64,
        device_id: &str,
    ) -> D1Result<RotationGrants> {
        if !self.devices.contains_key(device_id) {
            return Err(D1Error::KeyMissing(device_id.to_string()));
        }
        let out = self.advance(realm, steward, ledger_seq, Some(device_id))?;
        self.minimum_write_epoch = out.epoch_id;
        Ok(out)
    }

    /// Build every grant for the next epoch first, then commit, so a failure leaves the state untouched.
    fn advance(
        &mut self,
        realm: &KRealm,
        steward: &StewardSigner,
        ledger_seq: u64,
        removing: Option<&str>,
    ) -> D1Result<RotationGrants> {
        let next = self.epoch_id.checked_add(1).ok_or(D1Error::EpochOverflow)?;
        let id = self.id();
        let k = derive_epoch_key_for_tag(realm, &self.tag, next);
        let mut grants = self
            .devices
            .iter()
            .filter(|(d, _)| Some(d.as_str()) != removing)
            .map(|(_, e)| {
                EpochGrant::issue(
                    steward,
                    &self.spec(&id, next, ledger_seq, e.writer_gen),
                    &e.public,
                    &k,
                )
            })
            .collect::<D1Result<Vec<_>>>()?;
        // The roster is a map keyed by device id; leave the batch in an order that is not that one.
        grants.sort_by_key(EpochGrant::publication_key);
        if let Some(d) = removing {
            if let Some(gone) = self.devices.remove(d) {
                self.retired_seal_keys.insert(*gone.public.as_bytes());
            }
        }
        self.epoch_id = next;
        self.rotated = true;
        Ok(RotationGrants {
            epoch_id: next,
            grants,
        })
    }

    /// Steward only: `K_epoch` for the current epoch.
    pub fn epoch_key(&self, realm: &KRealm) -> KEpoch {
        derive_epoch_key_for_tag(realm, &self.tag, self.epoch_id)
    }

    /// Steward only: `K_epoch` for an arbitrary epoch of this partition.
    pub fn epoch_key_for(&self, realm: &KRealm, epoch_id: u64) -> KEpoch {
        derive_epoch_key_for_tag(realm, &self.tag, epoch_id)
    }

    /// Steward only: encrypt a new block at the current epoch. A device seals with [`DeviceKeyring::seal`] instead.
    pub fn seal(&self, realm: &KRealm, plaintext: &[u8]) -> D1Result<D1Block> {
        D1Block::seal(&self.tag, self.epoch_id, &self.epoch_key(realm), plaintext)
    }

    /// Disaster recovery: open a block of any epoch of this partition using **only** the (recovered) `K_realm`. No
    /// device, grant or enrolment state is consulted, so it works with every device destroyed. A device opens blocks with
    /// [`DeviceKeyring::open`], which needs only the epoch key it was granted.
    pub fn open_with_realm(&self, realm: &KRealm, block: &D1Block) -> D1Result<Zeroizing<Vec<u8>>> {
        if block.tag != self.tag {
            return Err(D1Error::InvalidPartition(format!(
                "block belongs to tag {}, not {} (`{}`)",
                block.tag,
                self.tag,
                self.id()
            )));
        }
        block.open_with_realm(realm)
    }
}

/// Optional background re-key (`3.1A`): decrypt an old block with a device that holds its epoch key and write it fresh at
/// the partition's *current* epoch (new `K_dek`, new nonce). The device must hold both epoch keys, so no `K_realm` is
/// involved. Run it on sensitive partitions (`person:<id>/private`, passwords) to evict a revoked device from old data
/// too, once the old block is replaced.
pub fn rekey_block(
    block: &D1Block,
    keys: &DeviceKeyring,
    state: &PartitionState,
) -> D1Result<D1Block> {
    if block.tag != *state.tag() {
        return Err(D1Error::InvalidPartition(format!(
            "block belongs to tag {}, not {} (`{}`)",
            block.tag,
            state.tag(),
            state.id()
        )));
    }
    let pt = keys.open(block)?;
    keys.seal_for_tag(state.tag(), state.epoch_id(), &pt)
}

// ---------------------------------------------------------------------------------------------------------------
// Export / detach

/// One-time key protecting the epoch keys inside a [`PartitionBundle`]. Hand it to the departing member out of band.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct BundleKey([u8; 32]);

impl BundleKey {
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(b)
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for BundleKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BundleKey([redacted])")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrappedEpochKey {
    pub epoch_id: u64,
    pub nonce: [u8; 24],
    pub wrapped: Vec<u8>,
}

/// A self-contained copy of one `person:<id>/private` partition. Contains no `K_realm` and nothing from `household/*`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartitionBundle {
    pub partition: String,
    /// The tag every block of the bundle carries.
    pub tag: PartitionTag,
    pub blocks: Vec<D1Block>,
    pub epoch_keys: Vec<WrappedEpochKey>,
}

fn bundle_aad(partition: &str, tag: &PartitionTag, epoch_id: u64) -> Vec<u8> {
    let mut aad = b"benixos-d1-bundle-v4".to_vec();
    put_lp(&mut aad, partition.as_bytes());
    aad.extend_from_slice(tag.as_bytes());
    aad.extend_from_slice(&epoch_id.to_be_bytes());
    aad
}

/// Export `blocks` of a person's private partition. Only [`PartitionKind::PersonPrivate`] is exportable; every block
/// must belong to it (a stray household block is an error, never silently included or dropped).
pub fn export_partition_bundle(
    state: &PartitionState,
    realm: &KRealm,
    blocks: &[D1Block],
) -> D1Result<(PartitionBundle, BundleKey)> {
    if !matches!(state.kind(), PartitionKind::PersonPrivate(_)) {
        return Err(D1Error::NotDetachable(state.id()));
    }
    let pid = state.id();
    if let Some(b) = blocks.iter().find(|b| b.tag != state.tag) {
        return Err(D1Error::InvalidPartition(format!(
            "block with tag {} cannot be exported with `{pid}`",
            b.tag
        )));
    }
    let key = BundleKey::from_bytes(super::keys::random_bytes32()?);
    let mut epochs: Vec<u64> = blocks.iter().map(|b| b.epoch_id).collect();
    epochs.sort_unstable();
    epochs.dedup();
    let mut epoch_keys = Vec::with_capacity(epochs.len());
    for e in epochs {
        let k = derive_epoch_key_for_tag(realm, &state.tag, e);
        let (nonce, wrapped) = aead_seal(
            key.as_bytes(),
            &bundle_aad(&pid, &state.tag, e),
            k.as_bytes(),
        )?;
        epoch_keys.push(WrappedEpochKey {
            epoch_id: e,
            nonce,
            wrapped,
        });
    }
    Ok((
        PartitionBundle {
            partition: pid,
            tag: state.tag,
            blocks: blocks.to_vec(),
            epoch_keys,
        },
        key,
    ))
}

/// A bundle after import: the unwrapped epoch keys, ready to open the bundle's blocks. No device key is involved.
pub struct ImportedPartition {
    pub partition: String,
    pub tag: PartitionTag,
    pub blocks: Vec<D1Block>,
    epoch_keys: BTreeMap<u64, KEpoch>,
}

impl ImportedPartition {
    pub fn open(&self, index: usize) -> D1Result<Zeroizing<Vec<u8>>> {
        let block = self
            .blocks
            .get(index)
            .ok_or_else(|| D1Error::MalformedBlock("no such block".into()))?;
        if block.tag != self.tag {
            return Err(D1Error::InvalidPartition(format!(
                "block belongs to tag {}, not {} (`{}`)",
                block.tag, self.tag, self.partition
            )));
        }
        let k = self
            .epoch_keys
            .get(&block.epoch_id)
            .ok_or_else(|| D1Error::KeyMissing(format!("epoch {}", block.epoch_id)))?;
        block.open(k)
    }
}

pub fn import_partition_bundle(
    bundle: &PartitionBundle,
    key: &BundleKey,
) -> D1Result<ImportedPartition> {
    if !matches!(
        PartitionKind::parse(&bundle.partition)?,
        PartitionKind::PersonPrivate(_)
    ) {
        return Err(D1Error::NotDetachable(bundle.partition.clone()));
    }
    // Every block must claim the bundle's tag *before* any key is unwrapped or any block is opened.
    if let Some(b) = bundle.blocks.iter().find(|b| b.tag != bundle.tag) {
        return Err(D1Error::InvalidPartition(format!(
            "bundle for `{}` contains a block with tag {}",
            bundle.partition, b.tag
        )));
    }
    let mut epoch_keys = BTreeMap::new();
    for w in &bundle.epoch_keys {
        let raw = Zeroizing::new(aead_open(
            key.as_bytes(),
            &w.nonce,
            &bundle_aad(&bundle.partition, &bundle.tag, w.epoch_id),
            &w.wrapped,
        )?);
        if raw.len() != 32 {
            return Err(D1Error::AeadAuthFailed);
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        epoch_keys.insert(w.epoch_id, KEpoch::from_bytes(arr));
        arr.zeroize();
    }
    Ok(ImportedPartition {
        partition: bundle.partition.clone(),
        tag: bundle.tag,
        blocks: bundle.blocks.clone(),
        epoch_keys,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::d1::seal::DeviceSealKey;

    #[test]
    fn a_device_has_one_outstanding_challenge_which_a_new_one_replaces_and_a_revocation_keeps() {
        let realm = KRealm::generate().unwrap();
        let mut st =
            PartitionState::new(&realm, PartitionKind::person_private("person-a").unwrap())
                .unwrap();
        let roster: BTreeMap<String, [u8; 32]> = [
            ("device-a".to_string(), [1u8; 32]),
            ("device-b".to_string(), [2u8; 32]),
        ]
        .into();
        let first = st.issue_enrol_challenge(&roster, "device-a").unwrap();
        assert_eq!(st.challenges.len(), 1);
        let second = st.issue_enrol_challenge(&roster, "device-a").unwrap();
        assert_ne!(first, second, "128 random bits do not repeat");
        assert_eq!(st.challenges.len(), 1, "a new challenge replaces the old");
        assert_eq!(st.challenges["device-a"], second);
        let device_b = st.issue_enrol_challenge(&roster, "device-b").unwrap();
        assert_eq!(st.challenges.len(), 2);
        assert_ne!(device_b, second);
        assert_ne!(device_b, [0u8; 16]);
        // An id the roster does not list gets none and leaves no state.
        assert!(st.issue_enrol_challenge(&roster, "stranger").is_err());
        assert_eq!(st.challenges.len(), 2);
        // A device that is enrolled and then revoked keeps its outstanding challenge entry untouched.
        st.enroll_unattested("device-a", DeviceSealKey::generate().unwrap().public())
            .unwrap();
        let steward = crate::d1::cert::test_signer();
        st.revoke_device(&realm, &steward, 1, "device-a").unwrap();
        assert_eq!(st.challenges["device-a"], second);
    }

    #[test]
    fn a_challenge_is_random_in_all_sixteen_bytes() {
        let realm = KRealm::generate().unwrap();
        let mut st =
            PartitionState::new(&realm, PartitionKind::person_private("person-a").unwrap())
                .unwrap();
        let roster: BTreeMap<String, [u8; 32]> = [("device-a".to_string(), [1u8; 32])].into();
        let issued: Vec<EnrolChallenge> = (0..256)
            .map(|_| st.issue_enrol_challenge(&roster, "device-a").unwrap())
            .collect();
        // Uniform bytes: 256 draws show about 162 distinct values per position, and a position that is fixed, narrowed to a
        // few values or copied from another shows far fewer. 100 is more than 10 standard deviations below the mean.
        for position in 0..issued[0].len() {
            let distinct: BTreeSet<u8> = issued.iter().map(|c| c[position]).collect();
            assert!(distinct.len() >= 100, "byte {position}: {}", distinct.len());
        }
    }

    #[test]
    fn revoke_at_max_epoch_is_an_error_and_changes_nothing() {
        let realm = KRealm::generate().unwrap();
        let steward = crate::d1::cert::test_signer();
        let mut st =
            PartitionState::new(&realm, PartitionKind::person_private("person-a").unwrap())
                .unwrap();
        st.enroll_unattested("device-a", DeviceSealKey::generate().unwrap().public())
            .unwrap();
        st.epoch_id = u64::MAX;
        assert_eq!(
            st.revoke_device(&realm, &steward, 1, "device-a")
                .unwrap_err(),
            D1Error::EpochOverflow
        );
        assert!(
            st.is_enrolled("device-a"),
            "a failed revocation keeps the device"
        );
        assert_eq!(st.epoch_id(), u64::MAX);
        assert_eq!(st.minimum_write_epoch(), 1);
    }

    // ---- the restore ledger: layout, bounds, order, merging --------------------------------------------------------------

    use crate::d1::cert::{test_signer, CertStore, RealmRoot};

    fn certs() -> CertStore {
        let signer = test_signer();
        let root = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
        let mut store =
            CertStore::new(RealmRoot::new(&root.verifying_key(), signer.cert().realm_id).unwrap());
        store.add_certificate(signer.cert()).unwrap();
        store
    }

    fn state() -> PartitionState {
        let realm = KRealm::generate().unwrap();
        PartitionState::new(&realm, PartitionKind::person_private("person-a").unwrap()).unwrap()
    }

    type LedgerDevice<'a> = (&'a str, u32, u32, Vec<([u8; 16], u64)>);

    /// A signed ledger written by hand for `st`'s partition.
    fn ledger(st: &PartitionState, next_seq: u64, devices: &[LedgerDevice]) -> Vec<u8> {
        let mut out = LEDGER_MAGIC.to_vec();
        out.extend_from_slice(st.tag.as_bytes());
        out.extend_from_slice(&next_seq.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&(devices.len() as u32).to_be_bytes());
        for (id, gen, count, nonces) in devices {
            super::super::crypto::put_lp(&mut out, id.as_bytes());
            out.extend_from_slice(&gen.to_be_bytes());
            out.extend_from_slice(&count.to_be_bytes());
            out.extend_from_slice(&(nonces.len() as u32).to_be_bytes());
            for (n, seq) in nonces {
                out.extend_from_slice(n);
                out.extend_from_slice(&seq.to_be_bytes());
            }
        }
        sign_ledger(&test_signer(), out)
    }

    fn nonce(i: u32) -> [u8; 16] {
        let mut n = [0u8; 16];
        n[12..].copy_from_slice(&(i + 1).to_be_bytes());
        n
    }

    /// `k` nonces for one device, answered in order from `first_seq`.
    fn nonces(from: u32, k: usize, first_seq: u64) -> Vec<([u8; 16], u64)> {
        (0..k as u32)
            .map(|i| (nonce(from + i), first_seq + u64::from(i)))
            .collect()
    }

    #[test]
    fn a_ledger_holds_as_many_devices_nonces_and_requests_as_its_bounds_and_no_more() {
        let (st, certs) = (state(), certs());
        let load = |bytes: &[u8]| {
            let mut s = state();
            s.tag = st.tag;
            s.import_restore_ledger(bytes, &certs)
        };
        let ids: Vec<String> = (0..MAX_LEDGER_DEVICES + 1)
            .map(|i| format!("d{i:05}"))
            .collect();
        let devices = |n: usize| -> Vec<LedgerDevice> {
            ids[..n]
                .iter()
                .map(|id| (id.as_str(), 1, 0, vec![]))
                .collect()
        };
        assert!(load(&ledger(&st, 1, &devices(MAX_LEDGER_DEVICES))).is_ok());
        assert!(load(&ledger(&st, 1, &devices(MAX_LEDGER_DEVICES + 1))).is_err());
        let with = |k: usize, count: u32| {
            ledger(
                &st,
                k as u64 + 1,
                &[("device-a", 1, count, nonces(0, k, 0))],
            )
        };
        assert!(load(&with(MAX_ANSWERED_NONCES, 0)).is_ok());
        assert!(load(&with(MAX_ANSWERED_NONCES + 1, 0)).is_err());
        assert!(load(&with(0, super::super::restore::MAX_RESTORE_REQUESTS as u32)).is_ok());
        assert!(load(&with(
            0,
            super::super::restore::MAX_RESTORE_REQUESTS as u32 + 1
        ))
        .is_err());
    }

    #[test]
    fn a_ledger_wants_devices_and_nonces_in_ascending_order_and_answer_numbers_below_the_next() {
        let (st, certs) = (state(), certs());
        let load = |bytes: &[u8]| state_with_tag(&st).import_restore_ledger(bytes, &certs);
        let n = |i| (nonce(i), u64::from(i));
        for (bad, why) in [
            (
                ledger(&st, 9, &[("venus", 1, 0, vec![]), ("mars", 1, 0, vec![])]),
                "devices out of order",
            ),
            (
                ledger(&st, 9, &[("mars", 1, 0, vec![]), ("mars", 1, 0, vec![])]),
                "devices out of order",
            ),
            (
                ledger(&st, 9, &[("venus", 1, 0, vec![n(2), n(1)])]),
                "nonces out of order",
            ),
            (
                ledger(&st, 9, &[("venus", 1, 0, vec![n(1), n(1)])]),
                "nonces out of order",
            ),
            (
                ledger(&st, 1, &[("venus", 1, 0, vec![(nonce(1), 1)])]),
                "answer number",
            ),
        ] {
            let e = load(&bad).unwrap_err();
            assert!(e.to_string().contains(why), "{why}: {e}");
        }
        assert!(load(&ledger(
            &st,
            9,
            &[("mars", 1, 0, vec![]), ("venus", 1, 0, vec![n(1), n(2)])]
        ))
        .is_ok());
        // Trailing bytes after the signature, a bad magic, a bad device id and a short file.
        let good = ledger(&st, 9, &[("venus", 1, 0, vec![])]);
        let mut longer = good.clone();
        longer.push(0);
        assert!(load(&longer).is_err());
        assert!(load(&good[..10]).is_err());
        let mut body = ledger_body_unsigned(&st, "");
        assert!(load(&sign_ledger(&test_signer(), body.clone())).is_err());
        body[0] ^= 1;
        assert!(load(&sign_ledger(&test_signer(), body)).is_err());
        let mut body = ledger_body_unsigned(&st, "venus");
        body.push(0);
        assert!(load(&sign_ledger(&test_signer(), body)).is_err());
    }

    fn state_with_tag(st: &PartitionState) -> PartitionState {
        let mut s = state();
        s.tag = st.tag;
        s
    }

    /// The unsigned body of a ledger naming one device `id`, with nothing else in it.
    fn ledger_body_unsigned(st: &PartitionState, id: &str) -> Vec<u8> {
        let mut out = LEDGER_MAGIC.to_vec();
        out.extend_from_slice(st.tag.as_bytes());
        out.extend_from_slice(&1u64.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&1u32.to_be_bytes());
        super::super::crypto::put_lp(&mut out, id.as_bytes());
        out.extend_from_slice(&[0u8; 12]);
        out
    }

    #[test]
    fn a_merged_ledger_keeps_the_bound_by_dropping_the_oldest_answers_and_always_loads_again() {
        let (st, certs) = (state(), certs());
        let top = MAX_ANSWERED_NONCES;
        // The state holds answers 0..top; the ledger holds the newer top answers (answer numbers top..2*top), which is the
        // bound exactly, so it may omit the older ones.
        let mut held = state_with_tag(&st);
        held.import_restore_ledger(
            &ledger(&st, top as u64, &[("device-a", 3, 2, nonces(0, top, 0))]),
            &certs,
        )
        .unwrap();
        let newer = ledger(
            &st,
            2 * top as u64,
            &[("device-a", 5, 4, nonces(top as u32, top, top as u64))],
        );
        held.import_restore_ledger(&newer, &certs).unwrap();
        let merged = held.export_restore_ledger(&test_signer());
        // What was exported loads into a fresh state, with the newest answers, the larger generation and the larger count.
        let mut fresh = state_with_tag(&st);
        fresh.import_restore_ledger(&merged, &certs).unwrap();
        assert_eq!(fresh.export_restore_ledger(&test_signer()), merged);
        assert_eq!(fresh.restore_nonces["device-a"].len(), top);
        assert!(fresh.restore_nonces["device-a"].contains_key(&nonce(2 * top as u32 - 1)));
        assert!(!fresh.restore_nonces["device-a"].contains_key(&nonce(0)));
        assert_eq!(fresh.max_issued_gen["device-a"], 5);
        assert_eq!(fresh.restore_requests["device-a"], 4);
        assert_eq!(fresh.restore_seq, 2 * top as u64);
        // A steward that holds as many answered nonces as the bound refuses the device, whatever its count.
        let request = super::super::restore::RestoreRequest::sign(
            &ed25519_dalek::SigningKey::from_bytes(&[9; 32]),
            &test_signer().cert().realm_id,
            &st.tag,
            "device-a",
            &[0; super::super::restore::BACKUP_ID_LEN],
            &[0xee; 16],
        )
        .unwrap();
        let roster: BTreeMap<String, [u8; 32]> = BTreeMap::from([(
            "device-a".to_string(),
            ed25519_dalek::SigningKey::from_bytes(&[9; 32])
                .verifying_key()
                .to_bytes(),
        )]);
        fresh
            .enroll_unattested("device-a", DeviceSealKey::generate().unwrap().public())
            .unwrap();
        // (enrolling reset the count; the nonce memory is what is full)
        let e = fresh
            .issue_restore_grant(&test_signer(), &roster, &request, 1, |_| Ok(()))
            .unwrap_err();
        assert!(matches!(e, D1Error::RestoreRefused(_)), "{e:?}");
    }

    #[test]
    fn a_ledger_may_omit_only_the_oldest_answers_and_only_when_it_is_at_the_bound() {
        let (st, certs) = (state(), certs());
        let top = MAX_ANSWERED_NONCES;
        let mut held = state_with_tag(&st);
        held.import_restore_ledger(
            &ledger(&st, 10, &[("device-a", 3, 0, nonces(0, 5, 5))]),
            &certs,
        )
        .unwrap();
        let before = held.export_restore_ledger(&test_signer());
        // Not at the bound: every nonce this state holds must be there.
        let e = held
            .import_restore_ledger(
                &ledger(&st, 10, &[("device-a", 3, 0, nonces(1, 4, 6))]),
                &certs,
            )
            .unwrap_err();
        assert!(e.to_string().contains("lost entries"), "{e}");
        // At the bound, but a nonce newer than the oldest it keeps is missing: refused.
        let mut at_bound = nonces(100, top - 1, 100);
        at_bound.push((nonce(2), 7));
        at_bound.sort();
        let e = held
            .import_restore_ledger(
                &ledger(&st, 10_000, &[("device-a", 3, 0, at_bound)]),
                &certs,
            )
            .unwrap_err();
        assert!(e.to_string().contains("lost entries"), "{e}");
        // A lower generation, and a missing device, are refused.
        let e = held
            .import_restore_ledger(
                &ledger(&st, 10, &[("device-a", 2, 0, nonces(0, 5, 5))]),
                &certs,
            )
            .unwrap_err();
        assert!(e.to_string().contains("generation"), "{e}");
        let e = held
            .import_restore_ledger(&ledger(&st, 10, &[("mars", 9, 0, vec![])]), &certs)
            .unwrap_err();
        assert!(e.to_string().contains("missing"), "{e}");
        assert_eq!(held.export_restore_ledger(&test_signer()), before);
        // A device the state holds nothing but a count for (no generation, no answered nonce) may be omitted.
        let mut counted = state_with_tag(&st);
        counted
            .import_restore_ledger(&ledger(&st, 1, &[("device-a", 0, 2, vec![])]), &certs)
            .unwrap();
        counted
            .import_restore_ledger(&ledger(&st, 1, &[("mars", 0, 0, vec![])]), &certs)
            .unwrap();
        // A device that holds a generation and no nonce may not be omitted either.
        let mut gen_only = state_with_tag(&st);
        gen_only
            .import_restore_ledger(&ledger(&st, 1, &[("device-a", 4, 0, vec![])]), &certs)
            .unwrap();
        let e = gen_only
            .import_restore_ledger(&ledger(&st, 1, &[("mars", 0, 0, vec![])]), &certs)
            .unwrap_err();
        assert!(e.to_string().contains("missing"), "{e}");
        // A nonce that is as old as the oldest the ledger keeps is not older than it: it may not be omitted.
        let mut tied = state_with_tag(&st);
        tied.import_restore_ledger(
            &ledger(&st, 10, &[("device-a", 1, 0, vec![(nonce(1), 5)])]),
            &certs,
        )
        .unwrap();
        let mut at_bound = nonces(100, top, 5);
        at_bound[0].1 = 5;
        let e = tied
            .import_restore_ledger(
                &ledger(&st, 10_000, &[("device-a", 1, 0, at_bound)]),
                &certs,
            )
            .unwrap_err();
        assert!(e.to_string().contains("lost entries"), "{e}");
        // At the bound with every kept answer newer than the omitted ones: accepted.
        assert!(held
            .import_restore_ledger(
                &ledger(&st, 10_000, &[("device-a", 3, 0, nonces(1000, top, 1000))]),
                &certs
            )
            .is_ok());
    }
}
