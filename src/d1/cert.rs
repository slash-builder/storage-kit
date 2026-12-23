//! The realm root, the steward certificate that lets the steward key sign grants, and the root's revocation of one.
//!
//! A device pins one thing: the **realm root**, an Ed25519 public key whose private half stays offline. The steward does
//! its day-to-day signing with its own key and carries a [`StewardCert`]: the realm root's signature over the steward's
//! signing key and the X25519 key registrations are sealed to. Certificates and revocations are realm-wide facts a
//! replica holds in a [`CertStore`]; a signature by a steward key is accepted only when it names (by serial) a certificate
//! the store holds, that chains to the pinned root, has not been revoked, and whose serial is not faulted.
//!
//! ```text
//! signed       = "benixos-d1 v4 steward cert\0" || realm_id(32) || u32be(cert_serial)
//!                || steward_sign_pub(32) || steward_seal_pub(32)
//! signature    = Ed25519(realm_root_sk, signed)                              (verified with verify_strict)
//! wire         = realm_id(32) || u32be(cert_serial) || steward_sign_pub(32) || steward_seal_pub(32) || signature(64)
//!              = 164 bytes
//! cert id      = (realm_id, cert_serial)                          (no hash of a certificate exists on any wire)
//!
//! revocation   signed = "benixos-d1 v4 steward cert revoke\0" || realm_id(32) || u32be(revoked_cert_serial)
//!                       || u32be(successor_cert_serial)
//!              wire   = realm_id(32) || u32be(revoked_cert_serial) || u32be(successor_cert_serial) || signature(64)
//!                     = 104 bytes
//! ```
//!
//! * **No time window and no clock.** A certificate has no validity period, and nothing in this module (or in grant
//!   acceptance) reads or is handed a time. Whether a certificate counts depends only on the facts held: it is held and
//!   chains to the root, and no revocation of it is held. A grant therefore stays valid after its certificate is
//!   superseded by a later one; only a revocation ends it.
//! * **Revocation is the root's, permanent and order-free.** A revocation names the serial it ends (and, for the
//!   record, a successor serial); it is verified under the pinned root and, once held, that serial is revoked whether
//!   or not its certificate arrived first. The store keeps the signed revocation and offers it to a peer
//!   ([`CertStore::revocations`]) as it offers certificates, so a replica that learned one can pass it on.
//! * **A serial belongs to one certificate.** The realm root signs at most one certificate body per serial. A store that
//!   holds two valid certificates with one serial and *different signed bodies* (realm id, serial, signing key, seal
//!   key) treats that serial as **faulted**: neither counts, in
//!   any order of arrival, and the store raises an alert ([`CertStore::add_alert_hook`]). Faulted is permanent. The
//!   store **keeps every valid certificate body it is given**, the clashing ones included, as facts that count for nothing
//!   ([`CertStore::certificates`]); a replica that hands its certificates to a peer therefore hands over both halves of
//!   the clash, and every replica that receives them reaches the same faulted state whichever it saw first.
//! * `cert_serial` is not otherwise interpreted here (no "a newer serial retires an older one", no monotonicity check):
//!   a certificate counts or not by the facts held about its serial.
//! * `successor_cert_serial` is signed and exposed but not interpreted here; the format has no distinguished "no
//!   successor" value.
//! * Both public keys must be canonical, full-order keys (checked by [`StewardCert::verify`], and before signing by
//!   [`StewardCert::issue`]).

use super::crypto::{strict_verifying_key, Reader};
use super::error::{D1Error, D1Result};
use super::seal::DeviceSealPublic;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::collections::BTreeMap;
use std::sync::{Arc, RwLock, RwLockReadGuard};

/// Bytes of a realm id.
pub const REALM_ID_LEN: usize = 32;
/// Bytes of a certificate in its wire form.
pub const STEWARD_CERT_LEN: usize = STEWARD_CERT_BODY_LEN + 64;
/// Bytes of the signed body of a certificate (everything but the signature): `realm_id || serial || sign_pub || seal_pub`.
const STEWARD_CERT_BODY_LEN: usize = 32 + 4 + 32 + 32;
/// Bytes of a certificate revocation in its wire form.
pub const STEWARD_CERT_REVOCATION_LEN: usize = 32 + 4 + 4 + 64;
const CTX_CERT: &[u8] = b"benixos-d1 v4 steward cert\0";
const CTX_REVOKE: &[u8] = b"benixos-d1 v4 steward cert revoke\0";

/// The pinned realm: the realm root key a device trusts without a certificate, and the realm id it is pinned together
/// with.
///
/// The realm id is 32 bytes chosen independently of the root key when the realm is created ([`RealmRoot::new_realm_id`]).
/// It is **not** derived from the root: every certificate, revocation, grant, attestation, registration and writer-key
/// derivation in the realm binds the id, so a realm that is re-keyed under a new id (even one that keeps the same root
/// key) shares no valid object with the realm it replaces.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RealmRoot {
    key: VerifyingKey,
    realm_id: [u8; REALM_ID_LEN],
}

impl RealmRoot {
    /// Pin `root` together with `realm_id`. A root that is not a canonical Ed25519 point, or is of small order, is
    /// [`D1Error::InvalidKey`]; so is a realm id that is all zeros or equal to the root key's own bytes.
    pub fn new(root: &VerifyingKey, realm_id: [u8; REALM_ID_LEN]) -> D1Result<Self> {
        Self::from_bytes(&root.to_bytes(), realm_id)
    }

    pub fn from_bytes(root: &[u8; 32], realm_id: [u8; REALM_ID_LEN]) -> D1Result<Self> {
        let key = strict_verifying_key(root)?;
        if realm_id == [0u8; REALM_ID_LEN] {
            return Err(D1Error::InvalidKey("realm id is all zeros".into()));
        }
        if realm_id == *root {
            return Err(D1Error::InvalidKey(
                "realm id must not be the realm root key".into(),
            ));
        }
        Ok(Self { key, realm_id })
    }

    /// A fresh realm id: 32 random bytes from the OS RNG.
    pub fn new_realm_id() -> D1Result<[u8; REALM_ID_LEN]> {
        super::crypto::random_array::<REALM_ID_LEN>()
    }

    /// The realm id this root is pinned with.
    pub fn realm_id(&self) -> [u8; REALM_ID_LEN] {
        self.realm_id
    }

    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.key
    }
}

/// A steward's certificate: the realm root's signature over the steward's signing key and seal key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StewardCert {
    pub realm_id: [u8; REALM_ID_LEN],
    pub cert_serial: u32,
    /// The Ed25519 key that signs grants (and writer lists).
    pub steward_sign_pub: [u8; 32],
    /// The X25519 key writer-key registrations are HPKE-sealed to.
    pub steward_seal_pub: DeviceSealPublic,
    pub signature: [u8; 64],
}

impl StewardCert {
    /// Certify a steward. Done offline with the realm root's private key. A signing key that is not a canonical
    /// full-order Ed25519 key, or a seal key that is not a canonical key HPKE can seal to, is refused.
    pub fn issue(
        realm_root: &SigningKey,
        realm_id: &[u8; REALM_ID_LEN],
        cert_serial: u32,
        steward_sign: &VerifyingKey,
        steward_seal: &DeviceSealPublic,
    ) -> D1Result<Self> {
        let steward_sign_pub = strict_verifying_key(&steward_sign.to_bytes())?.to_bytes();
        steward_seal.validate()?;
        let mut cert = StewardCert {
            realm_id: *realm_id,
            cert_serial,
            steward_sign_pub,
            steward_seal_pub: *steward_seal,
            signature: [0u8; 64],
        };
        cert.signature = realm_root.sign(&cert.signing_bytes()).to_bytes();
        Ok(cert)
    }

    /// The signed content: everything the root's signature covers, after the domain string.
    fn body(&self) -> [u8; STEWARD_CERT_BODY_LEN] {
        let mut out = [0u8; STEWARD_CERT_BODY_LEN];
        out[..32].copy_from_slice(&self.realm_id);
        out[32..36].copy_from_slice(&self.cert_serial.to_be_bytes());
        out[36..68].copy_from_slice(&self.steward_sign_pub);
        out[68..].copy_from_slice(self.steward_seal_pub.as_bytes());
        out
    }

    fn signing_bytes(&self) -> Vec<u8> {
        let mut out = CTX_CERT.to_vec();
        out.extend_from_slice(&self.body());
        out
    }

    /// The 164 wire bytes.
    pub fn to_bytes(&self) -> [u8; STEWARD_CERT_LEN] {
        let mut out = [0u8; STEWARD_CERT_LEN];
        out[..STEWARD_CERT_BODY_LEN].copy_from_slice(&self.body());
        out[STEWARD_CERT_BODY_LEN..].copy_from_slice(&self.signature);
        out
    }

    /// Strict parse: exactly 164 bytes. Parsing proves nothing about authenticity or key validity; call
    /// [`StewardCert::verify`].
    pub fn from_bytes(bytes: &[u8]) -> D1Result<Self> {
        let mut r = Reader::new(bytes);
        let cert = StewardCert {
            realm_id: r.array()?,
            cert_serial: r.u32()?,
            steward_sign_pub: r.array()?,
            steward_seal_pub: DeviceSealPublic::from_bytes(r.array()?),
            signature: r.array()?,
        };
        r.finish()?;
        Ok(cert)
    }

    /// Check the certificate against the pinned `root`, and return the steward's signing key. The certificate must name
    /// this realm, carry the root's valid signature (strictly verified), name a signing key that is a canonical Ed25519
    /// point of full order, and a seal key that is canonical and usable. There is no time check: see the module docs.
    pub fn verify(&self, root: &RealmRoot) -> D1Result<VerifyingKey> {
        if self.realm_id != root.realm_id() {
            return Err(D1Error::InvalidGrant(
                "steward certificate is for another realm".into(),
            ));
        }
        root.key
            .verify_strict(
                &self.signing_bytes(),
                &Signature::from_bytes(&self.signature),
            )
            .map_err(|_| D1Error::BadSignature)?;
        let sign = strict_verifying_key(&self.steward_sign_pub)?;
        self.steward_seal_pub.validate()?;
        Ok(sign)
    }
}

/// The realm root's permanent revocation of one steward certificate, by serial.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StewardCertRevocation {
    pub realm_id: [u8; REALM_ID_LEN],
    pub revoked_cert_serial: u32,
    /// The serial of the certificate that replaces the revoked one. Signed, and recorded for whoever republishes what
    /// the revoked steward had issued; this crate does not interpret it.
    pub successor_cert_serial: u32,
    pub signature: [u8; 64],
}

impl StewardCertRevocation {
    /// Revoke `revoked_cert_serial`, naming `successor_cert_serial`. Done offline with the realm root's private key.
    pub fn issue(
        realm_root: &SigningKey,
        realm_id: &[u8; REALM_ID_LEN],
        revoked_cert_serial: u32,
        successor_cert_serial: u32,
    ) -> Self {
        let mut r = StewardCertRevocation {
            realm_id: *realm_id,
            revoked_cert_serial,
            successor_cert_serial,
            signature: [0u8; 64],
        };
        r.signature = realm_root.sign(&r.signing_bytes()).to_bytes();
        r
    }

    fn body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(STEWARD_CERT_REVOCATION_LEN);
        out.extend_from_slice(&self.realm_id);
        out.extend_from_slice(&self.revoked_cert_serial.to_be_bytes());
        out.extend_from_slice(&self.successor_cert_serial.to_be_bytes());
        out
    }

    fn signing_bytes(&self) -> Vec<u8> {
        let mut out = CTX_REVOKE.to_vec();
        out.extend_from_slice(&self.body());
        out
    }

    /// The 104 wire bytes.
    pub fn to_bytes(&self) -> [u8; STEWARD_CERT_REVOCATION_LEN] {
        let mut out = self.body();
        out.extend_from_slice(&self.signature);
        out.try_into().expect("a revocation is 104 bytes")
    }

    /// Strict parse: exactly 104 bytes. Parsing proves nothing about authenticity; call
    /// [`StewardCertRevocation::verify`].
    pub fn from_bytes(bytes: &[u8]) -> D1Result<Self> {
        let mut r = Reader::new(bytes);
        let rev = StewardCertRevocation {
            realm_id: r.array()?,
            revoked_cert_serial: r.u32()?,
            successor_cert_serial: r.u32()?,
            signature: r.array()?,
        };
        r.finish()?;
        Ok(rev)
    }

    /// Check that the pinned `root` signed this revocation (strictly) for this realm.
    pub fn verify(&self, root: &RealmRoot) -> D1Result<()> {
        if self.realm_id != root.realm_id() {
            return Err(D1Error::InvalidGrant(
                "certificate revocation is for another realm".into(),
            ));
        }
        root.key
            .verify_strict(
                &self.signing_bytes(),
                &Signature::from_bytes(&self.signature),
            )
            .map_err(|_| D1Error::BadSignature)
    }
}

/// What a [`CertStore`] knows about a certificate serial.
#[derive(Debug, PartialEq, Eq)]
pub enum CertStatus<'a> {
    /// No certificate with this serial is held and no revocation of it is held. A signature naming it cannot be
    /// checked yet.
    Unknown,
    /// A revocation of this serial is held (whether or not the certificate itself is). Permanent.
    Revoked,
    /// Valid certificates with this serial and different signed bodies are held (all of them are kept as facts), so none
    /// counts. Permanent.
    Faulted,
    /// Held, chains to the pinned root, not revoked, and the only certificate with its serial.
    Live(&'a StewardCert),
}

/// What [`CertStore::add_certificate`] did with a valid certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertAdded {
    /// A new certificate for a serial nothing was held for.
    New,
    /// A certificate with the same signed body was already held (the very same bytes, or the same body under another valid
    /// root signature: those are one certificate). Nothing changed that matters: of two signatures over one body the
    /// smaller is the one kept and offered.
    AlreadyHeld,
    /// A valid certificate with this serial and a different signed body was already held, and this one is now held beside
    /// it: the serial is faulted, whichever arrived first, and none of them counts.
    SerialFaulted,
}

/// An alert a [`CertStore`] raises for a human or a supervisor, never as an error to the caller of an operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertAlert {
    /// Two valid certificates with one serial and different signed bodies are held: a fault in what the realm root issued.
    /// Raised once, when the serial first becomes faulted.
    SerialFaulted { serial: u32 },
}

type AlertHook = std::sync::Arc<dyn Fn(&CertAlert) + Send + Sync>;

/// An alert that was raised, with the hooks to call for it.
type Raised = Option<(Vec<AlertHook>, CertAlert)>;

/// The certificate facts one replica holds: the pinned realm root, every certificate that chains to it, and every
/// revocation of one. Everything in it is verified under the root at the door, and only ever grows, so what a serial
/// means ([`CertStatus`]) is a function of the facts held and not of the order they arrived in or of any clock.
#[derive(Clone)]
pub struct CertStore {
    root: RealmRoot,
    /// Every valid certificate held, by `(serial, signed body)`: usually one per serial, and two or more for a faulted one
    /// (a serial is faulted exactly when it holds more than one body). One body signed twice is one entry, and the entry
    /// keeps the smaller signature. The order is a function of the certificates alone.
    certs: BTreeMap<(u32, [u8; STEWARD_CERT_BODY_LEN]), (StewardCert, VerifyingKey)>,
    /// Every valid revocation held, by `(revoked serial, successor serial)`: the signed objects themselves, so that they
    /// can be offered to a peer exactly as certificates are. A serial is revoked when it has at least one entry. The same
    /// revocation signed twice is one entry (the smaller signature is kept, so what is offered does not depend on the order
    /// of arrival); two revocations of one serial that name different successors are both kept.
    revoked: BTreeMap<u32, BTreeMap<u32, StewardCertRevocation>>,
    alerts: Vec<AlertHook>,
    /// How many times what a serial means (held, revoked, faulted) has changed in this store. Only ever grows: a holder of
    /// a [`SharedCertStore`] compares it with the value it last acted on to know whether a fact reached it from elsewhere.
    generation: u64,
}

impl std::fmt::Debug for CertStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertStore")
            .field("certificates", &self.certs.len())
            .field("revoked", &self.revoked.keys().collect::<Vec<_>>())
            .field("faulted", &self.faulted_serials().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl CertStore {
    /// A store that trusts `root` and holds nothing else.
    pub fn new(root: RealmRoot) -> Self {
        Self {
            root,
            certs: BTreeMap::new(),
            revoked: BTreeMap::new(),
            alerts: Vec::new(),
            generation: 0,
        }
    }

    pub fn root(&self) -> &RealmRoot {
        &self.root
    }

    /// How many times what a serial means has changed here (a certificate arrived for a serial that had none, a second
    /// body made a serial faulted, a serial was revoked for the first time). It only grows, so two readings that are equal
    /// mean nothing that matters changed between them.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Call `hook` whenever this store raises a [`CertAlert`], in addition to the hooks added before it (they are all
    /// called, in the order they were added). A hook runs on the caller's thread, inside the operation that found the
    /// fault; on a [`SharedCertStore`] it runs after the replica's facts have been released, so it may read them.
    pub fn add_alert_hook(&mut self, hook: impl Fn(&CertAlert) + Send + Sync + 'static) {
        self.alerts.push(std::sync::Arc::new(hook));
    }

    /// Hold `cert` if it verifies under the pinned root (anything that does not changes nothing and cannot fault a
    /// serial). Idempotent. A certificate is identified by its signed body (realm id, serial and both keys), not by the
    /// bytes of the root's signature: the same body under a second valid signature is the same certificate, and the
    /// smaller signature is the one kept, so that what is offered does not depend on the order of arrival. A valid
    /// certificate with a held serial and a *different* body makes the serial faulted; both stay held
    /// ([`CertStore::certificates`]) and neither counts. A certificate whose serial is revoked is kept (it is a fact) but
    /// counts for nothing.
    pub fn add_certificate(&mut self, cert: &StewardCert) -> D1Result<CertAdded> {
        let (added, raised) = self.add_certificate_deferring_alert(cert)?;
        if let Some((hooks, alert)) = raised {
            for hook in &hooks {
                hook(&alert);
            }
        }
        Ok(added)
    }

    /// Whether adding `cert` would change nothing: it verifies under the pinned root, and the store holds its signed body
    /// already under a signature that is not larger. Reads only.
    fn would_change_nothing(&self, cert: &StewardCert) -> D1Result<bool> {
        cert.verify(&self.root)?;
        Ok(self
            .certs
            .get(&(cert.cert_serial, cert.body()))
            .is_some_and(|(kept, _)| cert.signature >= kept.signature))
    }

    /// [`CertStore::add_certificate`] without calling the alert hooks: the alert it raised, if any, is returned with the
    /// hooks to call, so that the caller can call them when it is no longer holding anything.
    fn add_certificate_deferring_alert(
        &mut self,
        cert: &StewardCert,
    ) -> D1Result<(CertAdded, Raised)> {
        let key = cert.verify(&self.root)?;
        let serial = cert.cert_serial;
        let id = (serial, cert.body());
        if let Some((kept, _)) = self.certs.get_mut(&id) {
            if cert.signature < kept.signature {
                *kept = cert.clone();
            }
            return Ok((CertAdded::AlreadyHeld, None));
        }
        let held_before = self.held_for(serial).count();
        self.certs.insert(id, (cert.clone(), key));
        self.generation += 1;
        if held_before == 0 {
            return Ok((CertAdded::New, None));
        }
        // A different valid certificate with a serial that already has one: the serial is faulted. The alert is raised
        // once, when it first becomes so (a third certificate for it only adds a fact).
        let raised = (held_before == 1 && !self.alerts.is_empty())
            .then(|| (self.alerts.clone(), CertAlert::SerialFaulted { serial }));
        Ok((CertAdded::SerialFaulted, raised))
    }

    /// Every valid certificate this store holds, in `(serial, signed body)` order, **including every certificate of a
    /// faulted serial and of a revoked one**: what a replica offers a peer so that the peer reaches the same state. A
    /// certificate listed here does not necessarily count; ask [`CertStore::status`].
    pub fn certificates(&self) -> impl Iterator<Item = &StewardCert> + '_ {
        self.certs.values().map(|(cert, _)| cert)
    }

    /// Every valid certificate held for `serial`: none, one, or (a faulted serial) several, in signed-body order.
    pub fn certificates_for(&self, serial: u32) -> impl Iterator<Item = &StewardCert> + '_ {
        self.held_for(serial).map(|(cert, _)| cert)
    }

    fn held_for(&self, serial: u32) -> impl Iterator<Item = &(StewardCert, VerifyingKey)> + '_ {
        self.certs
            .range(
                (serial, [0u8; STEWARD_CERT_BODY_LEN])..=(serial, [0xffu8; STEWARD_CERT_BODY_LEN]),
            )
            .map(|(_, held)| held)
    }

    /// Hold a revocation if it verifies under the pinned root. Idempotent and order-free: the named serial is revoked
    /// now, whether or not a certificate for it is held, and stays revoked. The signed revocation itself is kept as a
    /// fact ([`CertStore::revocations`]), so that this replica can pass it on. Returns whether this call revoked a serial
    /// that was not already revoked.
    pub fn apply_revocation(&mut self, revocation: &StewardCertRevocation) -> D1Result<bool> {
        revocation.verify(&self.root)?;
        let held = self
            .revoked
            .entry(revocation.revoked_cert_serial)
            .or_default();
        let first_for_serial = held.is_empty();
        match held.get_mut(&revocation.successor_cert_serial) {
            None => {
                held.insert(revocation.successor_cert_serial, revocation.clone());
            }
            // The same revocation with another valid signature: keep one, the same one on every replica.
            Some(kept) if revocation.signature < kept.signature => *kept = revocation.clone(),
            Some(_) => {}
        }
        if first_for_serial {
            self.generation += 1;
        }
        Ok(first_for_serial)
    }

    /// Every valid revocation this store holds, in `(revoked serial, successor serial)` order, whether or not the
    /// certificate it names is held: what a replica offers a peer, with [`CertStore::certificates`], so that the peer
    /// reaches the same state.
    pub fn revocations(&self) -> impl Iterator<Item = &StewardCertRevocation> + '_ {
        self.revoked.values().flat_map(BTreeMap::values)
    }

    pub fn is_revoked(&self, serial: u32) -> bool {
        self.revoked.contains_key(&serial)
    }

    /// Whether valid certificates with two or more different signed bodies are held for `serial`.
    pub fn is_faulted(&self, serial: u32) -> bool {
        self.held_for(serial).nth(1).is_some()
    }

    /// Serials with a clash, in order.
    pub fn faulted_serials(&self) -> impl Iterator<Item = u32> + '_ {
        let mut out: Vec<u32> = Vec::new();
        let mut previous: Option<u32> = None;
        for (serial, _) in self.certs.keys() {
            if previous == Some(*serial) && out.last() != Some(serial) {
                out.push(*serial);
            }
            previous = Some(*serial);
        }
        out.into_iter()
    }

    pub fn status(&self, serial: u32) -> CertStatus<'_> {
        if self.revoked.contains_key(&serial) {
            return CertStatus::Revoked;
        }
        let mut held = self.held_for(serial);
        match (held.next(), held.next()) {
            (None, _) => CertStatus::Unknown,
            (Some((cert, _)), None) => CertStatus::Live(cert),
            (Some(_), Some(_)) => CertStatus::Faulted,
        }
    }

    /// The signing key of a certificate that is held, not revoked and not faulted.
    pub(crate) fn live_signing_key(&self, serial: u32) -> Option<&VerifyingKey> {
        match self.status(serial) {
            CertStatus::Live(_) => self.held_for(serial).next().map(|(_, key)| key),
            _ => None,
        }
    }

    /// Whether a serial counts for nothing (revoked or faulted).
    pub(crate) fn is_void(&self, serial: u32) -> bool {
        self.revoked.contains_key(&serial) || self.is_faulted(serial)
    }
}

/// The certificate facts of **one replica**, shared: every holder of a clone of this handle (the [`super::grant::DeviceKeyring`]
/// and every partition store) reads and extends the same [`CertStore`], so a certificate or a revocation that one of them
/// learns is known to all of them at once.
///
/// What a holder derives from those facts (a keyring's keys, a partition store's lists, floor and stored set) is brought up
/// to date by that holder's own `sync_certificates`, which every operation that changes it calls first. Until it has, a
/// holder that is behind says so ([`CertStore::generation`] differs from the one it last acted on) and answers fail closed:
/// a partition store reports its floor as not fresh and a keyring holds no key. A replica that learns a certificate through
/// one holder therefore calls `sync_certificates` on the others, or lets their next operation do it.
///
/// Cloning the handle shares the store; to copy it, take a [`SharedCertStore::snapshot`] and make a handle of that. No
/// guard on the facts ever reaches a caller: reading them is a snapshot (owned), so nothing a caller does can stall a
/// holder that is learning a fact, and the alert hooks run after the facts are released.
#[derive(Clone)]
pub struct SharedCertStore(Arc<RwLock<CertStore>>);

impl std::fmt::Debug for SharedCertStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("SharedCertStore")
            .field(&*self.read())
            .finish()
    }
}

impl From<CertStore> for SharedCertStore {
    /// A handle on a store of its own. Clone the handle to share it.
    fn from(store: CertStore) -> Self {
        SharedCertStore(Arc::new(RwLock::new(store)))
    }
}

impl SharedCertStore {
    pub fn new(store: CertStore) -> Self {
        store.into()
    }

    /// Read the facts, inside the crate: the guard must never reach a caller, who could hold it while another holder
    /// learns a fact.
    pub(crate) fn read(&self) -> RwLockReadGuard<'_, CertStore> {
        // Nothing here panics while it holds the lock for writing; if some thread did, the facts are still whole.
        self.0.read().unwrap_or_else(|e| e.into_inner())
    }

    /// A copy of the facts as they are now. It is the caller's own: it holds nothing, and does not change when the replica
    /// learns more.
    pub fn snapshot(&self) -> CertStore {
        self.read().clone()
    }

    /// [`CertStore::add_certificate`], for every holder of this handle. The alert hooks run after the facts are released.
    /// A certificate that is held already is found under the read lock, so a peer that offers the certificates a replica
    /// holds, on every sync, never makes the replica's other holders wait for the write lock.
    pub fn add_certificate(&self, cert: &StewardCert) -> D1Result<CertAdded> {
        if self.read().would_change_nothing(cert)? {
            return Ok(CertAdded::AlreadyHeld);
        }
        let (added, raised) = self
            .0
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .add_certificate_deferring_alert(cert)?;
        if let Some((hooks, alert)) = raised {
            for hook in &hooks {
                hook(&alert);
            }
        }
        Ok(added)
    }

    /// [`CertStore::apply_revocation`], for every holder of this handle.
    pub fn apply_revocation(&self, revocation: &StewardCertRevocation) -> D1Result<bool> {
        self.0
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .apply_revocation(revocation)
    }

    /// [`CertStore::add_alert_hook`]: the hook is added to the replica's, whichever holder adds it.
    pub fn add_alert_hook(&self, hook: impl Fn(&CertAlert) + Send + Sync + 'static) {
        self.0
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .add_alert_hook(hook);
    }

    /// [`CertStore::generation`].
    pub fn generation(&self) -> u64 {
        self.read().generation()
    }

    /// The pinned realm root.
    pub fn root(&self) -> RealmRoot {
        *self.read().root()
    }

    /// Whether `other` is a handle on the same facts.
    pub fn ptr_eq(&self, other: &SharedCertStore) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

/// What the steward signs grants with: its Ed25519 key and the certificate that vouches for it.
pub struct StewardSigner {
    key: SigningKey,
    cert: StewardCert,
}

impl StewardSigner {
    /// Pair `key` with `cert`. The certificate must name `key`'s public key.
    pub fn new(key: SigningKey, cert: StewardCert) -> D1Result<Self> {
        if cert.steward_sign_pub != key.verifying_key().to_bytes() {
            return Err(D1Error::InvalidKey(
                "certificate is for another steward key".into(),
            ));
        }
        Ok(Self { key, cert })
    }

    pub fn cert(&self) -> &StewardCert {
        &self.cert
    }

    /// The serial of the certificate this signer's signatures name.
    pub fn cert_serial(&self) -> u32 {
        self.cert.cert_serial
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    pub(crate) fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.key.sign(message).to_bytes()
    }
}

impl std::fmt::Debug for StewardSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StewardSigner([redacted])")
    }
}

/// The realm id the unit tests use: not the root key.
#[cfg(test)]
pub(crate) fn test_realm_id() -> [u8; REALM_ID_LEN] {
    std::array::from_fn(|i| 0x80 + i as u8)
}

/// A fresh realm root and a steward certified by it, for unit tests.
#[cfg(test)]
pub(crate) fn test_signer() -> StewardSigner {
    let seed = |b: u8| SigningKey::from_bytes(&[b; 32]);
    let (root, steward) = (seed(1), seed(2));
    let seal = super::seal::DeviceSealKey::from_bytes([3; 32]).public();
    let cert =
        StewardCert::issue(&root, &test_realm_id(), 1, &steward.verifying_key(), &seal).unwrap();
    StewardSigner::new(steward, cert).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::d1::seal::DeviceSealKey;

    fn key(b: u8) -> SigningKey {
        SigningKey::from_bytes(&[b; 32])
    }

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    fn seal(b: u8) -> DeviceSealPublic {
        DeviceSealKey::from_bytes([b; 32]).public()
    }

    // Produced by a separate program (the layouts written from the specification, Ed25519 checked against a pure-Python
    // RFC 8032 implementation): root seed 0x11 * 32 (realm id 0x80 ..= 0x9f, independent of the root key), steward seed 0x22 * 32, steward seal
    // key 0x55 * 32, serial 5; the second certificate is serial 6, steward seed 0x23, seal key 0x56; the revocation
    // revokes serial 5 naming serial 6.
    const CERT: &str = "\
        808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f00000005a09aa5f47a6759802ff955f8\
        dc2d2a14a5c99d23be97f864127ff9383455a4f038ab664bd86f77d7e66bdd9ae0792913a94fd8b33a1260027e4b46c1\
        f4884c67141ef985f13cc91a26b63c2bb29f4d1a5df3cd8bb6456f5adae96b339fb3d47cb7d37785287ced6a395b587f\
        a22511e1b9cae67641cec620b54d641ce7ce5604";
    const CERT2: &str = "\
        808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f0000000674f85cda34d1c27c46214847\
        31e91579c3d9c6cfc0d94b281aa11e9162058aa9dccf9fc001b345c77474e76e1021bde04f7ea0ed8ee61f7f6f1a4e47\
        a5af2f549ab9b7763651558224902863b7d3785a2a12b5309c441c757722085a837c3b95ec3ebfee0445e9a5a324986a\
        fc1964618f1340f68aaf22dec555b3986fd6860d";
    const REVOCATION: &str = "\
        808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f0000000500000006dd28cf4523862eed\
        2e91aefc5ec31f24673b0ba4459c67e5f1e17db8ce01fb3108412804ef0fd16185bd4e06192ed1ce9a9256446ae2a3db\
        475ae01560534701";
    // The same messages signed by the root with a small-order R (the identity point): a lenient verifier accepts them.
    const SMALL_ORDER_R_CERT_SIG: &str = "\
        01000000000000000000000000000000000000000000000000000000000000005e9f6ae18797c82a36adbdc2a3427554\
        138f0f4bf06390b0b4345338624fe502";
    const SMALL_ORDER_R_REV_SIG: &str = "\
        0100000000000000000000000000000000000000000000000000000000000000b7de2e963b783fd26704ec9a51e8dea1\
        400434546bca8d04e26de2b8e692c00b";

    // A second valid root signature over the same certificate body as `CERT` (a different nonce), made by `resig.py` in
    // pure RFC 8032 arithmetic and checked with OpenSSL. It sorts after the one `CERT` carries, so the smaller one stays.
    const CERT_ALT_SIG: &str = "\
        423a5ec7536bc148e603ee5af48e0d3f682ccd2b23a4e61413d426230fb1beed3ceed8324658bd7debdbf5a3f8b8bf58\
        a5f4d0cb9b6ea011fa5af9787a9d3904";

    // A second valid root signature over the same revocation body (a different nonce), made by `resig.py` in pure
    // RFC 8032 arithmetic. It sorts before the one `REVOCATION` carries, so keeping the smaller signature replaces it.
    const REVOCATION_ALT_SIG: &str = "\
        78aae008d2d7e60bea9af27ee23684280d175c05ed94ec85ea3bf080314ec6e5f417f5d2d565c218488aed8dca156f5e\
        1717686be40d924d1491c46441919309";

    fn root() -> RealmRoot {
        RealmRoot::new(&key(0x11).verifying_key(), test_realm_id()).unwrap()
    }

    fn realm_id() -> [u8; 32] {
        root().realm_id()
    }

    fn cert_with(serial: u32, steward: u8, seal_seed: u8) -> StewardCert {
        StewardCert::issue(
            &key(0x11),
            &realm_id(),
            serial,
            &key(steward).verifying_key(),
            &seal(seal_seed),
        )
        .unwrap()
    }

    fn cert() -> StewardCert {
        cert_with(5, 0x22, 0x55)
    }

    fn cert2() -> StewardCert {
        cert_with(6, 0x23, 0x56)
    }

    fn revoke(serial: u32, successor: u32) -> StewardCertRevocation {
        StewardCertRevocation::issue(&key(0x11), &realm_id(), serial, successor)
    }

    #[test]
    fn the_known_answer_certificate() {
        let c = cert();
        assert_eq!(c.to_bytes().as_slice(), h(CERT));
        assert_eq!(c.to_bytes().len(), STEWARD_CERT_LEN);
        assert_eq!(STEWARD_CERT_LEN, 164);
        assert_eq!(StewardCert::from_bytes(&h(CERT)).unwrap(), c);
        assert_eq!(c.realm_id, realm_id());
        assert_eq!(c.cert_serial, 5);
        assert_eq!(c.steward_sign_pub, key(0x22).verifying_key().to_bytes());
        assert_eq!(c.steward_seal_pub, seal(0x55));
        assert_eq!(c.verify(&root()).unwrap(), key(0x22).verifying_key());
        let c2 = cert2();
        assert_eq!(c2.to_bytes().as_slice(), h(CERT2));
        assert_eq!(c2.cert_serial, 6);
    }

    #[test]
    fn the_known_answer_revocation() {
        let r = revoke(5, 6);
        assert_eq!(r.to_bytes().as_slice(), h(REVOCATION));
        assert_eq!(STEWARD_CERT_REVOCATION_LEN, 104);
        assert_eq!(
            StewardCertRevocation::from_bytes(&h(REVOCATION)).unwrap(),
            r
        );
        assert_eq!((r.revoked_cert_serial, r.successor_cert_serial), (5, 6));
        r.verify(&root()).unwrap();
    }

    #[test]
    fn every_byte_of_a_certificate_and_of_a_revocation_is_signed() {
        let mut bytes = cert().to_bytes();
        for i in 0..bytes.len() {
            let orig = bytes[i];
            bytes[i] ^= 1;
            let ok = StewardCert::from_bytes(&bytes).and_then(|t| t.verify(&root()));
            assert!(ok.is_err(), "bit flip in certificate byte {i} was accepted");
            bytes[i] = orig;
        }
        let mut bytes = revoke(5, 6).to_bytes();
        for i in 0..bytes.len() {
            let orig = bytes[i];
            bytes[i] ^= 1;
            let ok = StewardCertRevocation::from_bytes(&bytes).and_then(|t| t.verify(&root()));
            assert!(ok.is_err(), "bit flip in revocation byte {i} was accepted");
            bytes[i] = orig;
        }
    }

    #[test]
    fn the_root_must_be_the_pinned_one_and_the_realm_must_match() {
        let c = cert();
        let other = RealmRoot::new(&key(0x12).verifying_key(), test_realm_id()).unwrap();
        assert!(c.verify(&other).is_err());
        // A certificate issued by another root is not trusted, and neither is one that merely names the right realm.
        let by_other = StewardCert::issue(
            &key(0x12),
            &realm_id(),
            5,
            &key(0x22).verifying_key(),
            &seal(0x55),
        )
        .unwrap();
        assert_eq!(by_other.verify(&root()).unwrap_err(), D1Error::BadSignature);
        // Validly signed by the pinned root, but naming a different realm id: the realm check refuses it.
        let foreign = StewardCert::issue(
            &key(0x11),
            &[9; 32],
            5,
            &key(0x22).verifying_key(),
            &seal(0x55),
        )
        .unwrap();
        let err = foreign.verify(&root()).unwrap_err();
        assert!(
            matches!(&err, D1Error::InvalidGrant(m) if m.contains("another realm")),
            "{err:?}"
        );
        let rev = StewardCertRevocation::issue(&key(0x11), &[9; 32], 5, 6);
        let err = rev.verify(&root()).unwrap_err();
        assert!(
            matches!(&err, D1Error::InvalidGrant(m) if m.contains("another realm")),
            "{err:?}"
        );
        let rev = StewardCertRevocation::issue(&key(0x12), &realm_id(), 5, 6);
        assert_eq!(rev.verify(&root()).unwrap_err(), D1Error::BadSignature);
    }

    #[test]
    fn the_root_signature_is_verified_strictly() {
        use ed25519_dalek::Verifier;
        let sig: [u8; 64] = h(SMALL_ORDER_R_CERT_SIG).try_into().unwrap();
        let mut c = cert();
        c.signature = sig;
        assert!(
            key(0x11)
                .verifying_key()
                .verify(&c.signing_bytes(), &Signature::from_bytes(&sig))
                .is_ok(),
            "control: the lenient check accepts this signature"
        );
        assert_eq!(c.verify(&root()).unwrap_err(), D1Error::BadSignature);
        let mut store = CertStore::new(root());
        assert_eq!(
            store.add_certificate(&c).unwrap_err(),
            D1Error::BadSignature
        );

        let sig: [u8; 64] = h(SMALL_ORDER_R_REV_SIG).try_into().unwrap();
        let mut r = revoke(5, 6);
        r.signature = sig;
        assert!(
            key(0x11)
                .verifying_key()
                .verify(&r.signing_bytes(), &Signature::from_bytes(&sig))
                .is_ok(),
            "control: the lenient check accepts this signature"
        );
        assert_eq!(r.verify(&root()).unwrap_err(), D1Error::BadSignature);
        assert_eq!(
            store.apply_revocation(&r).unwrap_err(),
            D1Error::BadSignature
        );
        assert!(!store.is_revoked(5));
    }

    #[test]
    fn wire_form_is_strict() {
        let bytes = cert().to_bytes();
        for cut in [0, 1, 100, 163] {
            assert!(StewardCert::from_bytes(&bytes[..cut]).is_err(), "{cut}");
        }
        let mut longer = bytes.to_vec();
        longer.push(0);
        assert!(StewardCert::from_bytes(&longer).is_err());
        // A value of another length does not parse.
        assert!(StewardCert::from_bytes(&[0u8; 152]).is_err());

        let rbytes = revoke(5, 6).to_bytes();
        for cut in [0, 1, 40, 103] {
            assert!(
                StewardCertRevocation::from_bytes(&rbytes[..cut]).is_err(),
                "{cut}"
            );
        }
        let mut longer = rbytes.to_vec();
        longer.push(0);
        assert!(StewardCertRevocation::from_bytes(&longer).is_err());
    }

    /// Encodings of the small-order points of Edwards25519, in the forms an implementation might meet.
    fn small_order_keys() -> Vec<[u8; 32]> {
        [
            "0100000000000000000000000000000000000000000000000000000000000000",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000080",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        ]
        .map(|s| h(s).try_into().unwrap())
        .to_vec()
    }

    #[test]
    fn small_order_and_non_canonical_keys_are_refused_as_root_and_as_steward_signing_key() {
        for small in small_order_keys() {
            assert!(
                matches!(
                    RealmRoot::from_bytes(&small, test_realm_id()),
                    Err(D1Error::InvalidKey(_))
                ),
                "{}",
                hex::encode(small)
            );
            assert!(strict_verifying_key(&small).is_err());
            // A certificate naming a small-order signing key does not verify, even with the root's valid signature over it.
            let mut c = cert();
            c.steward_sign_pub = small;
            c.signature = key(0x11).sign(&c.signing_bytes()).to_bytes();
            assert!(c.verify(&root()).is_err(), "{}", hex::encode(small));
            if let Ok(vk) = VerifyingKey::from_bytes(&small) {
                assert!(StewardCert::issue(&key(0x11), &realm_id(), 1, &vk, &seal(0x55)).is_err());
            }
        }
        // Every encoding with y >= p is refused, including the ones the decoder itself accepts (it reduces y, so it
        // takes y = p + k as the point y = k), and `VerifyingKey::to_bytes` would hand the same bytes back.
        let mut decodable = 0;
        for k in 0..19u8 {
            for sign in [0u8, 0x80] {
                let mut enc = [0xffu8; 32];
                enc[0] = 0xed + k; // y = p + k, with p = 2^255 - 19
                enc[31] = 0x7f | sign;
                if let Ok(vk) = VerifyingKey::from_bytes(&enc) {
                    decodable += 1;
                    assert_eq!(vk.to_bytes(), enc, "to_bytes is not a re-encoding");
                }
                assert!(
                    strict_verifying_key(&enc).is_err(),
                    "non-canonical y = p + {k} accepted"
                );
            }
        }
        assert!(
            decodable > 0,
            "the test must include encodings the decoder accepts"
        );
        // The point with x = 0 and the sign bit set ("negative zero") is a second spelling of x = 0: refused, for both
        // points with x = 0 (y = 1 and y = -1), whatever else is said about their order.
        for y_byte0 in [0x01u8, 0xec] {
            let mut enc = [0u8; 32];
            enc[0] = y_byte0;
            if y_byte0 == 0xec {
                enc[1..31].fill(0xff);
                enc[31] = 0x7f;
            }
            enc[31] |= 0x80;
            assert!(strict_verifying_key(&enc).is_err(), "{}", hex::encode(enc));
        }
        // Canonical means y < p. Lowering any single byte of the all-ones tail keeps y below p, so it is canonical.
        for i in 1..31 {
            let mut y = [0xffu8; 32];
            y[0] = 0xff;
            y[31] = 0x7f;
            y[i] = 0xfe;
            assert!(crate::d1::crypto::below_field_prime(&y), "byte {i}");
        }
        // The boundary is exact: y = p - 1 is canonical (and, being the point of order two, refused as a small-order point), y = p is not.
        let mut below = [0xffu8; 32];
        below[0] = 0xec;
        below[31] = 0x7f;
        assert!(crate::d1::crypto::below_field_prime(&below));
        assert!(strict_verifying_key(&below).is_err());
        below[0] = 0xed;
        assert!(!crate::d1::crypto::below_field_prime(&below));
        // Only the top byte decides whether the value reaches p: a smaller top byte is below p whatever the rest holds, and
        // the sign bit does not count, so the same value with it set is not below p either.
        for top in [0x00u8, 0x40, 0x7e] {
            let mut under = [0xffu8; 32];
            under[31] = top;
            assert!(crate::d1::crypto::below_field_prime(&under), "top {top:#x}");
        }
        let mut signed = [0xffu8; 32];
        signed[0] = 0xed;
        signed[31] = 0xff;
        assert!(!crate::d1::crypto::below_field_prime(&signed));
        // A real key passes.
        assert!(RealmRoot::new(&key(0x11).verifying_key(), test_realm_id()).is_ok());
        assert!(strict_verifying_key(&key(0x22).verifying_key().to_bytes()).is_ok());
    }

    // A + T, made by a separate program (pure-Python RFC 8032 arithmetic): A is the public key of seed 0x22 * 32 (prime
    // order) and T is the order-8 point `c7176a70...037a`. The encoding is canonical, the point is on the curve and it is
    // not of small order (its order is 8 L), so it is not a prime-order ("torsion-free") key.
    const MIXED_ORDER_KEY: &str =
        "14f1182f309bf4e805188d364bcb3ca8810b321d305192d520c357e7f74cd166";

    #[test]
    fn a_key_of_mixed_order_is_accepted_and_a_pure_small_order_key_is_not() {
        // The rule this crate keeps: a key is accepted if its encoding is canonical and on the curve
        // and the point is not of small order. A point with a torsion component beside a prime-order one is neither
        // refused nor rewritten; only a point that is itself of small order is.
        let mixed: [u8; 32] = h(MIXED_ORDER_KEY).try_into().unwrap();
        let mixed_key =
            strict_verifying_key(&mixed).expect("a canonical, non-small-order key is accepted");
        assert_eq!(mixed_key.to_bytes(), mixed);
        assert!(!mixed_key.is_weak());
        // It is usable wherever a signing key is: a certificate for it is issued and verifies.
        let cert = StewardCert::issue(&key(0x11), &realm_id(), 1, &mixed_key, &seal(0x55)).unwrap();
        assert_eq!(cert.verify(&root()).unwrap().to_bytes(), mixed);
        // The torsion component alone (the order-8 point `T`) is refused, and so is the identity.
        for small in small_order_keys() {
            assert!(
                strict_verifying_key(&small).is_err(),
                "{}",
                hex::encode(small)
            );
        }
        let t8: [u8; 32] = h("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")
            .try_into()
            .unwrap();
        assert!(strict_verifying_key(&t8).is_err());
        // The honest key it was built from is accepted as well.
        assert!(strict_verifying_key(&key_bytes_of(0x22)).is_ok());
    }

    fn key_bytes_of(b: u8) -> [u8; 32] {
        key(b).verifying_key().to_bytes()
    }

    #[test]
    fn an_unusable_steward_seal_key_is_refused_at_issue_and_at_verify() {
        // Small-order and non-canonical X25519 keys: all-zero, one, the order-8 points, `p`, `p + 9`, the top bit.
        let mut bad: Vec<[u8; 32]> = vec![[0u8; 32]];
        let mut one = [0u8; 32];
        one[0] = 1;
        bad.push(one);
        let mut top = *seal(0x55).as_bytes();
        top[31] |= 0x80;
        bad.push(top);
        let mut p = [0xffu8; 32];
        p[0] = 0xed;
        p[31] = 0x7f;
        bad.push(p);
        let mut p9 = p;
        p9[0] = 0xed + 9;
        bad.push(p9);
        for b in bad {
            let public = DeviceSealPublic::from_bytes(b);
            assert!(
                StewardCert::issue(
                    &key(0x11),
                    &realm_id(),
                    1,
                    &key(0x22).verifying_key(),
                    &public
                )
                .is_err(),
                "{}",
                hex::encode(b)
            );
            // The root's valid signature over a certificate naming it does not make it usable.
            let mut c = cert();
            c.steward_seal_pub = public;
            c.signature = key(0x11).sign(&c.signing_bytes()).to_bytes();
            assert!(c.verify(&root()).is_err(), "{}", hex::encode(b));
            assert!(CertStore::new(root()).add_certificate(&c).is_err());
        }
    }

    #[test]
    fn a_signer_must_match_its_certificate() {
        assert!(StewardSigner::new(key(0x22), cert()).is_ok());
        assert!(matches!(
            StewardSigner::new(key(0x23), cert()),
            Err(D1Error::InvalidKey(_))
        ));
        let s = StewardSigner::new(key(0x22), cert()).unwrap();
        assert_eq!(s.verifying_key(), key(0x22).verifying_key());
        assert_eq!(s.cert(), &cert());
        assert_eq!(s.cert_serial(), 5);
        assert_eq!(format!("{s:?}"), "StewardSigner([redacted])");
    }

    #[test]
    fn a_store_holds_what_chains_to_the_root_and_nothing_else() {
        let mut store = CertStore::new(root());
        assert_eq!(store.root(), &root());
        let (c, c2) = (cert(), cert2());
        assert_eq!(store.status(5), CertStatus::Unknown);
        assert_eq!(store.add_certificate(&c).unwrap(), CertAdded::New);
        assert_eq!(store.status(5), CertStatus::Live(&c));
        // Idempotent.
        assert_eq!(store.add_certificate(&c).unwrap(), CertAdded::AlreadyHeld);
        // A later certificate does not retire an earlier one: superseding is not revoking.
        assert_eq!(store.add_certificate(&c2).unwrap(), CertAdded::New);
        assert_eq!(store.status(5), CertStatus::Live(&c));
        assert_eq!(store.status(6), CertStatus::Live(&c2));
        assert!(store.live_signing_key(5).is_some());
        // Nothing foreign gets in.
        let foreign = StewardCert::issue(
            &key(0x12),
            &realm_id(),
            7,
            &key(0x22).verifying_key(),
            &seal(0x55),
        )
        .unwrap();
        assert!(store.add_certificate(&foreign).is_err());
        assert_eq!(store.status(7), CertStatus::Unknown);
        assert!(store.live_signing_key(7).is_none());
    }

    #[test]
    fn a_revocation_is_permanent_and_does_not_depend_on_arrival_order() {
        let (c, c2) = (cert(), cert2());
        let rev = revoke(5, 6);

        // Certificate first, then its revocation.
        let mut a = CertStore::new(root());
        a.add_certificate(&c).unwrap();
        a.add_certificate(&c2).unwrap();
        assert!(a.apply_revocation(&rev).unwrap());
        // Revocation first, then the certificate.
        let mut b = CertStore::new(root());
        assert!(b.apply_revocation(&rev).unwrap());
        assert_eq!(b.status(5), CertStatus::Revoked);
        b.add_certificate(&c2).unwrap();
        b.add_certificate(&c).unwrap();
        for s in [&a, &b] {
            assert_eq!(s.status(5), CertStatus::Revoked);
            assert!(s.is_revoked(5));
            assert!(s.is_void(5));
            assert!(s.live_signing_key(5).is_none());
            // The successor is a separate certificate and is not touched.
            assert_eq!(s.status(6), CertStatus::Live(&c2));
            assert!(!s.is_void(6));
        }
        // Applying it again changes nothing and says so; adding the certificate again does not revive it.
        assert!(!a.apply_revocation(&rev).unwrap());
        a.add_certificate(&c).unwrap();
        assert_eq!(a.status(5), CertStatus::Revoked);
        // A revocation of a serial nobody holds is remembered too.
        assert!(a.apply_revocation(&revoke(99, 6)).unwrap());
        assert_eq!(a.status(99), CertStatus::Revoked);
    }

    #[test]
    fn only_the_pinned_root_can_revoke() {
        let mut store = CertStore::new(root());
        store.add_certificate(&cert()).unwrap();
        // The steward cannot revoke itself or anyone, and neither can another realm's root.
        for wrong in [
            StewardCertRevocation::issue(&key(0x22), &realm_id(), 5, 6),
            StewardCertRevocation::issue(&key(0x12), &realm_id(), 5, 6),
            StewardCertRevocation::issue(&key(0x11), &[9; 32], 5, 6),
        ] {
            assert!(store.apply_revocation(&wrong).is_err());
            assert!(matches!(store.status(5), CertStatus::Live(_)));
        }
    }

    #[test]
    fn two_valid_certificates_with_one_serial_fault_it_in_either_order_and_raise_an_alert() {
        use std::sync::{Arc, Mutex};
        let first = cert_with(5, 0x22, 0x55);
        let second = cert_with(5, 0x24, 0x57);
        assert_ne!(first, second);
        let mut outcomes = Vec::new();
        for order in [[&first, &second], [&second, &first]] {
            let alerts: Arc<Mutex<Vec<CertAlert>>> = Arc::default();
            let mut store = CertStore::new(root());
            let sink = Arc::clone(&alerts);
            store.add_alert_hook(move |a| sink.lock().unwrap().push(*a));
            assert_eq!(store.add_certificate(order[0]).unwrap(), CertAdded::New);
            assert!(matches!(store.status(5), CertStatus::Live(_)));
            assert!(alerts.lock().unwrap().is_empty());
            assert_eq!(
                store.add_certificate(order[1]).unwrap(),
                CertAdded::SerialFaulted
            );
            // Neither counts, and the alert fired once.
            assert_eq!(store.status(5), CertStatus::Faulted);
            assert!(store.is_faulted(5) && store.is_void(5));
            assert!(store.live_signing_key(5).is_none());
            assert_eq!(store.faulted_serials().collect::<Vec<_>>(), vec![5]);
            assert_eq!(
                *alerts.lock().unwrap(),
                vec![CertAlert::SerialFaulted { serial: 5 }]
            );
            // Both certificates are held, in an order that does not depend on which came first.
            assert_eq!(store.certificates_for(5).cloned().collect::<Vec<_>>(), {
                let mut both = vec![first.clone(), second.clone()];
                both.sort_by_key(|c| c.to_bytes());
                both
            });
            // Re-offering either certificate neither repeats the alert nor heals the serial; both are already held.
            assert_eq!(
                store.add_certificate(order[0]).unwrap(),
                CertAdded::AlreadyHeld
            );
            assert_eq!(
                store.add_certificate(order[1]).unwrap(),
                CertAdded::AlreadyHeld
            );
            assert_eq!(alerts.lock().unwrap().len(), 1);
            assert_eq!(store.status(5), CertStatus::Faulted);
            // Another serial is unaffected.
            store.add_certificate(&cert2()).unwrap();
            assert!(matches!(store.status(6), CertStatus::Live(_)));
            outcomes.push(format!("{:?}", store.status(5)));
        }
        assert_eq!(outcomes[0], outcomes[1]);
    }

    #[test]
    fn the_extreme_serials_work_like_any_other() {
        for serial in [0u32, 1, u32::MAX - 1, u32::MAX] {
            let mut store = CertStore::new(root());
            let (a, b) = (cert_with(serial, 0x22, 0x55), cert_with(serial, 0x24, 0x57));
            assert_eq!(store.status(serial), CertStatus::Unknown);
            assert_eq!(store.add_certificate(&a).unwrap(), CertAdded::New);
            assert_eq!(store.status(serial), CertStatus::Live(&a));
            assert!(store.live_signing_key(serial).is_some());
            assert_eq!(store.add_certificate(&b).unwrap(), CertAdded::SerialFaulted);
            assert_eq!(store.status(serial), CertStatus::Faulted);
            assert_eq!(store.certificates_for(serial).count(), 2);
            assert_eq!(store.faulted_serials().collect::<Vec<_>>(), vec![serial]);
            // The neighbours hold nothing.
            for other in [serial.wrapping_add(1), serial.wrapping_sub(1)] {
                assert_eq!(store.certificates_for(other).count(), 0, "{serial} {other}");
            }
        }
    }

    #[test]
    fn every_certificate_held_is_offered_in_an_order_that_does_not_depend_on_arrival() {
        let (a, b, c) = (
            cert_with(5, 0x22, 0x55),
            cert_with(5, 0x24, 0x57),
            cert_with(5, 0x26, 0x59),
        );
        let (other, late) = (cert2(), cert_with(9, 0x27, 0x5a));
        let orders: [[&StewardCert; 5]; 3] = [
            [&a, &b, &c, &other, &late],
            [&late, &c, &other, &b, &a],
            [&other, &b, &late, &a, &c],
        ];
        let mut offered = Vec::new();
        for order in orders {
            let alerts = std::sync::Arc::new(std::sync::Mutex::new(0usize));
            let sink = std::sync::Arc::clone(&alerts);
            let mut store = CertStore::new(root());
            store.add_alert_hook(move |_| *sink.lock().unwrap() += 1);
            for cert in order {
                store.add_certificate(cert).unwrap();
            }
            // Three certificates for serial 5 (the third is only one more fact, with no second alert).
            assert_eq!(*alerts.lock().unwrap(), 1);
            assert_eq!(store.certificates_for(5).count(), 3);
            assert_eq!(store.status(5), CertStatus::Faulted);
            assert!(matches!(store.status(6), CertStatus::Live(_)));
            assert!(matches!(store.status(9), CertStatus::Live(_)));
            assert_eq!(store.faulted_serials().collect::<Vec<_>>(), vec![5]);
            offered.push(store.certificates().cloned().collect::<Vec<_>>());
        }
        assert_eq!(offered[0].len(), 5);
        assert_eq!(offered[0], offered[1]);
        assert_eq!(offered[1], offered[2]);
        // Serial order first, then the wire bytes.
        let keys: Vec<(u32, [u8; STEWARD_CERT_LEN])> = offered[0]
            .iter()
            .map(|c| (c.cert_serial, c.to_bytes()))
            .collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted);

        // Several faulted serials are listed once each, in order.
        let mut store = CertStore::new(root());
        for cert in [
            cert_with(9, 0x27, 0x5a),
            cert_with(9, 0x28, 0x5b),
            cert_with(5, 0x22, 0x55),
            cert_with(5, 0x24, 0x57),
            cert_with(7, 0x29, 0x5c),
            cert_with(9, 0x2a, 0x5d),
        ] {
            store.add_certificate(&cert).unwrap();
        }
        assert_eq!(store.faulted_serials().collect::<Vec<_>>(), vec![5, 9]);
        assert!(!store.is_faulted(7));
        assert_eq!(store.certificates().count(), 6);
    }

    #[test]
    fn a_certificate_that_does_not_verify_cannot_fault_a_serial() {
        let mut store = CertStore::new(root());
        store.add_certificate(&cert()).unwrap();
        // Same serial, but signed by another root, naming another realm, or with a damaged signature: refused, no fault.
        let other_root_cert = StewardCert::issue(
            &key(0x12),
            &realm_id(),
            5,
            &key(0x24).verifying_key(),
            &seal(0x57),
        )
        .unwrap();
        let foreign_realm = StewardCert::issue(
            &key(0x11),
            &[9; 32],
            5,
            &key(0x24).verifying_key(),
            &seal(0x57),
        )
        .unwrap();
        let mut damaged = cert_with(5, 0x24, 0x57);
        damaged.signature[0] ^= 1;
        for bad in [other_root_cert, foreign_realm, damaged] {
            assert!(store.add_certificate(&bad).is_err());
            // It is not kept either: the store still holds exactly the one certificate it was given.
            assert_eq!(store.certificates().count(), 1);
            assert_eq!(store.certificates_for(5).count(), 1);
            assert!(!store.is_faulted(5));
            assert!(matches!(store.status(5), CertStatus::Live(_)));
        }
    }

    #[test]
    fn a_revoked_serial_stays_revoked_and_a_fault_is_still_reported_for_it() {
        let alerts = std::sync::Arc::new(std::sync::Mutex::new(0usize));
        let sink = std::sync::Arc::clone(&alerts);
        let mut store = CertStore::new(root());
        store.add_alert_hook(move |_| *sink.lock().unwrap() += 1);
        store.apply_revocation(&revoke(5, 6)).unwrap();
        store.add_certificate(&cert_with(5, 0x22, 0x55)).unwrap();
        store.add_certificate(&cert_with(5, 0x24, 0x57)).unwrap();
        assert_eq!(store.status(5), CertStatus::Revoked);
        assert!(store.is_faulted(5));
        assert_eq!(*alerts.lock().unwrap(), 1);
        // Both certificates of the revoked, faulted serial are still held as facts.
        assert_eq!(store.certificates_for(5).count(), 2);
    }

    /// Everything a store would hand a peer, as wire bytes: certificates first, then revocations.
    fn offered(store: &CertStore) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        (
            store
                .certificates()
                .map(|c| c.to_bytes().to_vec())
                .collect(),
            store.revocations().map(|r| r.to_bytes().to_vec()).collect(),
        )
    }

    #[test]
    fn a_revocation_is_kept_as_a_signed_fact_and_offered_like_a_certificate() {
        let (c, c2, rev) = (cert(), cert2(), revoke(5, 6));
        let mut a = CertStore::new(root());
        assert_eq!(a.revocations().count(), 0);
        a.add_certificate(&c).unwrap();
        a.add_certificate(&c2).unwrap();
        assert!(a.apply_revocation(&rev).unwrap());
        assert_eq!(a.revocations().collect::<Vec<_>>(), vec![&rev]);
        // A peer given what `a` offers, and nothing else, reaches the state `a` is in.
        let mut b = CertStore::new(root());
        for c in a.certificates() {
            b.add_certificate(c).unwrap();
        }
        for r in a.revocations() {
            assert!(b.apply_revocation(r).unwrap());
        }
        assert_eq!(b.status(5), CertStatus::Revoked);
        assert_eq!(b.status(6), CertStatus::Live(&c2));
        assert_eq!(offered(&a), offered(&b));
        // Offered revocations pass on again.
        let mut d = CertStore::new(root());
        for r in b.revocations() {
            d.apply_revocation(r).unwrap();
        }
        assert!(d.is_revoked(5));
    }

    #[test]
    fn applying_a_revocation_twice_is_idempotent_and_keeps_one_fact() {
        let rev = revoke(5, 6);
        let mut store = CertStore::new(root());
        assert!(store.apply_revocation(&rev).unwrap());
        let once = offered(&store);
        assert!(!store.apply_revocation(&rev).unwrap());
        assert!(!store.apply_revocation(&rev.clone()).unwrap());
        assert_eq!(store.revocations().count(), 1);
        assert_eq!(offered(&store), once);
        // A revocation that does not verify is not kept.
        let mut tampered = revoke(7, 8);
        tampered.signature[0] ^= 1;
        assert!(store.apply_revocation(&tampered).is_err());
        assert!(!store.is_revoked(7));
        assert_eq!(store.revocations().count(), 1);
    }

    #[test]
    fn two_revocations_of_one_serial_naming_different_successors_are_both_facts_and_the_serial_counts_once(
    ) {
        let (r6, r8) = (revoke(5, 6), revoke(5, 8));
        let mut results = Vec::new();
        for order in [[&r6, &r8], [&r8, &r6]] {
            let mut store = CertStore::new(root());
            assert!(store.apply_revocation(order[0]).unwrap());
            assert!(store.is_revoked(5));
            // The serial was already revoked: this call revoked nothing new, but the fact is kept.
            assert!(!store.apply_revocation(order[1]).unwrap());
            assert_eq!(store.revocations().count(), 2);
            assert_eq!(store.status(5), CertStatus::Revoked);
            results.push(offered(&store));
        }
        assert_eq!(results[0], results[1]);
        // In (revoked serial, successor serial) order.
        let successors: Vec<u32> = {
            let mut s = CertStore::new(root());
            s.apply_revocation(&revoke(9, 1)).unwrap();
            s.apply_revocation(&r8).unwrap();
            s.apply_revocation(&r6).unwrap();
            s.revocations().map(|r| r.successor_cert_serial).collect()
        };
        assert_eq!(successors, vec![6, 8, 1]);
    }

    #[test]
    fn the_same_revocation_signed_twice_is_one_fact_and_the_smaller_signature_is_kept_in_either_order(
    ) {
        let first = revoke(5, 6);
        let mut second = first.clone();
        second.signature = h(REVOCATION_ALT_SIG).try_into().unwrap();
        second
            .verify(&root())
            .expect("a valid signature by the root");
        assert_ne!(first.signature, second.signature);
        assert!(second.signature < first.signature, "the vector sorts first");
        let mut results = Vec::new();
        for order in [[&first, &second], [&second, &first]] {
            let mut store = CertStore::new(root());
            assert!(store.apply_revocation(order[0]).unwrap());
            assert!(!store.apply_revocation(order[1]).unwrap());
            assert_eq!(store.revocations().count(), 1);
            assert_eq!(
                store.revocations().next().unwrap().signature,
                second.signature
            );
            results.push(offered(&store));
        }
        assert_eq!(results[0], results[1]);
    }

    #[test]
    fn a_revocation_for_a_serial_not_yet_held_is_retained_and_takes_effect_when_the_certificate_arrives(
    ) {
        let (c, rev) = (cert(), revoke(5, 6));
        for revocation_first in [true, false] {
            let mut store = CertStore::new(root());
            if revocation_first {
                store.apply_revocation(&rev).unwrap();
                assert_eq!(store.status(5), CertStatus::Revoked);
                assert_eq!(store.certificates().count(), 0);
            }
            assert_eq!(store.add_certificate(&c).unwrap(), CertAdded::New);
            if !revocation_first {
                assert!(matches!(store.status(5), CertStatus::Live(_)));
                store.apply_revocation(&rev).unwrap();
            }
            assert_eq!(store.status(5), CertStatus::Revoked);
            assert!(store.live_signing_key(5).is_none());
            assert_eq!(store.revocations().collect::<Vec<_>>(), vec![&rev]);
            assert_eq!(store.certificates().collect::<Vec<_>>(), vec![&c]);
        }
    }

    #[test]
    fn a_peer_given_the_certificate_and_revocation_facts_reaches_the_same_state_in_every_order_of_three_facts(
    ) {
        let (c5, c6, rev) = (cert(), cert2(), revoke(5, 6));
        let mut original = CertStore::new(root());
        original.add_certificate(&c5).unwrap();
        original.add_certificate(&c6).unwrap();
        original.apply_revocation(&rev).unwrap();
        let want = offered(&original);
        // 0 = certificate 5, 1 = certificate 6, 2 = the revocation of 5.
        let orders = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];
        for order in orders {
            let mut peer = CertStore::new(root());
            for step in order {
                match step {
                    0 => {
                        peer.add_certificate(&c5).unwrap();
                    }
                    1 => {
                        peer.add_certificate(&c6).unwrap();
                    }
                    _ => {
                        peer.apply_revocation(&rev).unwrap();
                    }
                }
            }
            assert_eq!(offered(&peer), want, "{order:?}");
            assert_eq!(peer.status(5), CertStatus::Revoked, "{order:?}");
            assert_eq!(peer.status(6), CertStatus::Live(&c6), "{order:?}");
            // And the peer passes the same facts on: a third replica built from its offer is in the same state.
            let mut third = CertStore::new(root());
            for r in peer.revocations() {
                third.apply_revocation(r).unwrap();
            }
            for c in peer.certificates() {
                third.add_certificate(c).unwrap();
            }
            assert_eq!(offered(&third), want, "{order:?}");
            assert_eq!(third.status(5), CertStatus::Revoked, "{order:?}");
        }
    }

    fn resigned(c: &StewardCert) -> StewardCert {
        let mut alt = c.clone();
        alt.signature = h(CERT_ALT_SIG).try_into().unwrap();
        alt
    }

    #[test]
    fn the_same_certificate_body_signed_twice_is_one_certificate_and_does_not_fault_its_serial() {
        let first = cert();
        let second = resigned(&first);
        second
            .verify(&root())
            .expect("a valid signature by the root");
        assert_ne!(first.signature, second.signature);
        assert!(first.signature < second.signature, "the vector sorts after");
        let mut offered_bytes = Vec::new();
        for order in [[&first, &second], [&second, &first]] {
            let alerts = std::sync::Arc::new(std::sync::Mutex::new(0usize));
            let sink = std::sync::Arc::clone(&alerts);
            let mut store = CertStore::new(root());
            store.add_alert_hook(move |_| *sink.lock().unwrap() += 1);
            assert_eq!(store.add_certificate(order[0]).unwrap(), CertAdded::New);
            assert_eq!(
                store.add_certificate(order[1]).unwrap(),
                CertAdded::AlreadyHeld
            );
            // Live, not faulted, no alert, one certificate offered: the one with the smaller signature.
            assert!(matches!(store.status(5), CertStatus::Live(_)));
            assert!(!store.is_faulted(5));
            assert_eq!(store.faulted_serials().count(), 0);
            assert_eq!(*alerts.lock().unwrap(), 0);
            assert_eq!(store.certificates().count(), 1);
            assert_eq!(store.certificates_for(5).count(), 1);
            assert!(store.live_signing_key(5).is_some());
            assert!(!store.is_void(5));
            offered_bytes.push(store.certificates().next().unwrap().to_bytes());
        }
        assert_eq!(offered_bytes[0], offered_bytes[1]);
        assert_eq!(offered_bytes[0].to_vec(), h(CERT));
        // A body that differs in any one field still faults the serial: another seal key, or another signing key.
        for rival in [cert_with(5, 0x22, 0x56), cert_with(5, 0x24, 0x55)] {
            let mut store = CertStore::new(root());
            store.add_certificate(&first).unwrap();
            store.add_certificate(&second).unwrap();
            assert_eq!(
                store.add_certificate(&rival).unwrap(),
                CertAdded::SerialFaulted
            );
            assert_eq!(store.status(5), CertStatus::Faulted);
            assert_eq!(store.certificates().count(), 2);
        }
        // Down to the last byte of the body: a seal key that differs from the first one's in its final byte only.
        let mut tweaked = *seal(0x55).as_bytes();
        tweaked[31] ^= 1;
        let rival = StewardCert::issue(
            &key(0x11),
            &realm_id(),
            5,
            &key(0x22).verifying_key(),
            &DeviceSealPublic::from_bytes(tweaked),
        )
        .unwrap();
        let mut store = CertStore::new(root());
        store.add_certificate(&first).unwrap();
        assert_eq!(
            store.add_certificate(&rival).unwrap(),
            CertAdded::SerialFaulted
        );
    }

    #[test]
    fn a_serial_with_two_bodies_is_faulted_once_whatever_signatures_come_with_them_in_every_order()
    {
        // Facts: body A under its two signatures, and body B (another steward key). In every order of the three, serial 5
        // is faulted, there is exactly one alert, two certificates are held and offered (A with the smaller signature),
        // and the offer is the same.
        let (a1, b) = (cert(), cert_with(5, 0x24, 0x57));
        let a2 = resigned(&a1);
        let facts = [&a1, &a2, &b];
        let orders = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];
        let mut offers = Vec::new();
        for order in orders {
            let alerts = std::sync::Arc::new(std::sync::Mutex::new(0usize));
            let sink = std::sync::Arc::clone(&alerts);
            let mut store = CertStore::new(root());
            store.add_alert_hook(move |_| *sink.lock().unwrap() += 1);
            for i in order {
                store.add_certificate(facts[i]).unwrap();
            }
            assert_eq!(store.status(5), CertStatus::Faulted, "{order:?}");
            assert_eq!(*alerts.lock().unwrap(), 1, "{order:?}");
            assert_eq!(store.certificates_for(5).count(), 2, "{order:?}");
            offers.push(offered(&store).0);
        }
        assert!(offers.windows(2).all(|w| w[0] == w[1]));
        assert!(offers[0].contains(&a1.to_bytes().to_vec()));
        assert!(!offers[0].contains(&a2.to_bytes().to_vec()));
    }

    #[test]
    fn the_generation_counts_what_a_serial_means_changing_and_nothing_else() {
        let mut store = CertStore::new(root());
        assert_eq!(store.generation(), 0);
        let c5 = StewardCert::from_bytes(&h(CERT)).unwrap();
        let c6 = StewardCert::from_bytes(&h(CERT2)).unwrap();
        let rv = StewardCertRevocation::from_bytes(&h(REVOCATION)).unwrap();
        // A certificate for a serial that had none changes what the serial means.
        assert_eq!(store.add_certificate(&c5).unwrap(), CertAdded::New);
        assert_eq!(store.generation(), 1);
        // The same certificate again does not, nor does one that does not verify.
        assert_eq!(store.add_certificate(&c5).unwrap(), CertAdded::AlreadyHeld);
        let mut bad = c6.clone();
        bad.signature[0] ^= 1;
        assert!(store.add_certificate(&bad).is_err());
        assert_eq!(store.generation(), 1);
        // A second valid body for the serial makes it faulted: that is a change.
        let clash = StewardCert::issue(
            &key(0x11),
            &realm_id(),
            5,
            &key(0x24).verifying_key(),
            &seal(0x57),
        )
        .unwrap();
        assert_eq!(
            store.add_certificate(&clash).unwrap(),
            CertAdded::SerialFaulted
        );
        assert_eq!(store.generation(), 2);
        // A revocation does, once for a serial; the same revocation again does not.
        assert!(store.apply_revocation(&rv).unwrap());
        assert_eq!(store.generation(), 3);
        assert!(!store.apply_revocation(&rv).unwrap());
        assert_eq!(store.generation(), 3);
        // A certificate that arrives after the revocation of its serial is a fact too.
        assert_eq!(store.add_certificate(&c6).unwrap(), CertAdded::New);
        assert_eq!(store.generation(), 4);
    }

    #[test]
    fn adding_a_certificate_that_is_held_never_waits_for_the_write_lock() {
        let shared = SharedCertStore::new(CertStore::new(root()));
        let (c5, c6) = (cert(), cert2());
        assert_eq!(shared.add_certificate(&c5).unwrap(), CertAdded::New);
        // While another holder reads, a certificate that is held is answered at once; a new one has to wait for the readers.
        let reading = shared.read();
        let (tx, rx) = std::sync::mpsc::channel();
        let (h, held, new) = (shared.clone(), c5.clone(), c6.clone());
        let worker = std::thread::spawn(move || {
            tx.send(h.add_certificate(&held).unwrap()).unwrap();
            tx.send(h.add_certificate(&new).unwrap()).unwrap();
        });
        let first = rx.recv_timeout(std::time::Duration::from_secs(10));
        assert_eq!(first, Ok(CertAdded::AlreadyHeld));
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(200))
                .is_err(),
            "a new certificate takes the write lock, and waits for the reader"
        );
        drop(reading);
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(10)),
            Ok(CertAdded::New)
        );
        worker.join().unwrap();
        // A certificate that does not verify is refused under the read lock, and changes nothing.
        let foreign = StewardCert::issue(
            &key(0x12),
            &realm_id(),
            9,
            &key(0x24).verifying_key(),
            &seal(0x57),
        )
        .unwrap();
        let generation = shared.generation();
        assert!(shared.add_certificate(&foreign).is_err());
        assert_eq!(shared.generation(), generation);
        // A copy of a held body whose signature is not valid is refused, not taken for the held one.
        let mut tampered = c5.clone();
        tampered.signature = [0xff; 64];
        assert!(shared.add_certificate(&tampered).is_err());
        assert_eq!(shared.generation(), generation);
        assert_eq!(shared.add_certificate(&c5).unwrap(), CertAdded::AlreadyHeld);
    }

    #[test]
    fn a_shared_store_is_one_set_of_facts_for_every_clone_of_the_handle() {
        let shared = SharedCertStore::new(CertStore::new(root()));
        let other = shared.clone();
        assert!(shared.ptr_eq(&other));
        assert!(format!("{shared:?}").starts_with("SharedCertStore("));
        assert_eq!(shared.root(), root());
        let c5 = StewardCert::from_bytes(&h(CERT)).unwrap();
        assert_eq!(shared.add_certificate(&c5).unwrap(), CertAdded::New);
        assert!(matches!(other.read().status(5), CertStatus::Live(_)));
        assert_eq!((shared.generation(), other.generation()), (1, 1));
        let rv = StewardCertRevocation::from_bytes(&h(REVOCATION)).unwrap();
        assert!(other.apply_revocation(&rv).unwrap());
        assert!(shared.read().is_revoked(5));
        // A handle made of a copy of the facts is another replica's.
        let copy = SharedCertStore::new(shared.read().clone());
        assert!(!copy.ptr_eq(&shared));
        let c6 = StewardCert::from_bytes(&h(CERT2)).unwrap();
        copy.add_certificate(&c6).unwrap();
        assert!(matches!(shared.read().status(6), CertStatus::Unknown));
        // An alert hook is the store's, whichever holder set it: a clash found through the other raises it.
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = hits.clone();
        other.add_alert_hook(move |_| {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        });
        let clash = StewardCert::issue(
            &key(0x11),
            &realm_id(),
            5,
            &key(0x24).verifying_key(),
            &seal(0x57),
        )
        .unwrap();
        assert_eq!(
            shared.add_certificate(&clash).unwrap(),
            CertAdded::SerialFaulted
        );
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
