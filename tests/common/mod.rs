//! Shared helpers for the D-1 integration tests. The only party that holds `K_realm` is a [`Steward`]; a device is a
//! [`DeviceKeyring`] and holds nothing but its own seal key and the epoch keys the steward granted it.
#![allow(dead_code)]

use ed25519_dalek::SigningKey;
use std::cell::RefCell;
use std::collections::BTreeMap;
use storage_kit::d1::*;

/// The ledger sequence the tests issue grants under unless a test says otherwise.
pub const LEDGER: u64 = 1;

pub fn signer() -> SigningKey {
    SigningKey::from_bytes(&random_bytes32().unwrap())
}

/// A fresh realm id: 32 random bytes, independent of any root key.
pub fn new_realm_id() -> [u8; 32] {
    RealmRoot::new_realm_id().unwrap()
}

/// A fresh steward key certified by `root` under certificate `serial`, in the realm `realm_id`.
pub fn certified(root: &SigningKey, realm_id: &[u8; 32], serial: u32) -> StewardSigner {
    let key = signer();
    let seal = DeviceSealKey::generate().unwrap().public();
    let cert = StewardCert::issue(root, realm_id, serial, &key.verifying_key(), &seal).unwrap();
    StewardSigner::new(key, cert).unwrap()
}

pub fn realm() -> KRealm {
    KRealm::generate().unwrap()
}

/// A new partition at epoch 1 under `realm` (the tag is derived from the realm key, so only a realm holder can build one).
pub fn state(realm: &KRealm, kind: PartitionKind) -> PartitionState {
    PartitionState::new(realm, kind).unwrap()
}

/// The steward: the realm key, the (offline) realm root key, the realm id, and the certified signer it grants with.
pub struct Steward {
    pub realm: KRealm,
    pub root: SigningKey,
    pub realm_id: [u8; 32],
    pub key: StewardSigner,
    /// The identity key of every device the realm knows, by device id (what a roster would be built from).
    identities: RefCell<BTreeMap<String, SigningKey>>,
}

impl Steward {
    /// Assign the next writer generation to the enrolled device `id` of `st`, storing the restore ledger as a steward would
    /// (here, nowhere).
    pub fn bump(&self, st: &mut PartitionState, id: &str) -> D1Result<u32> {
        st.bump_writer_gen_persisted(id, &self.key, |_| Ok(()))
    }
}

impl Steward {
    pub fn new() -> Self {
        let root = signer();
        let realm_id = new_realm_id();
        Self {
            realm: realm(),
            key: certified(&root, &realm_id, 1),
            root,
            realm_id,
            identities: RefCell::new(BTreeMap::new()),
        }
    }

    /// The device's identity key (made on first use), as its owner would hold it.
    pub fn identity_of(&self, id: &str) -> SigningKey {
        self.identities
            .borrow_mut()
            .entry(id.to_string())
            .or_insert_with(signer)
            .clone()
    }

    /// The realm's roster: the identity public key of every device that has one.
    pub fn roster(&self) -> BTreeMap<String, [u8; 32]> {
        self.identities
            .borrow()
            .iter()
            .map(|(id, k)| (id.clone(), k.verifying_key().to_bytes()))
            .collect()
    }

    /// The challenge the steward issues device `id` for its next enrolment in `st`.
    pub fn challenge(&self, st: &mut PartitionState, id: &str) -> D1Result<EnrolChallenge> {
        self.identity_of(id);
        st.issue_enrol_challenge(&self.roster(), id)
    }

    /// The attestation device `id` would make for `public`, to enrol in the partition labelled `tag`, answering
    /// `challenge`, in this realm.
    pub fn attest(
        &self,
        tag: &PartitionTag,
        id: &str,
        challenge: EnrolChallenge,
        public: &DeviceSealPublic,
    ) -> D1Result<SealKeyAttestation> {
        SealKeyAttestation::sign(
            &self.identity_of(id),
            &self.realm_id,
            tag,
            id,
            &challenge,
            public,
        )
    }

    /// An attestation made by hand with the device's identity key, bypassing the checks `attest` makes on the device side,
    /// so a test can present the steward with a seal key no honest device would attest.
    pub fn attest_unchecked(
        &self,
        tag: &PartitionTag,
        id: &str,
        challenge: EnrolChallenge,
        public: &DeviceSealPublic,
    ) -> SealKeyAttestation {
        use ed25519_dalek::Signer;
        let identity = self.identity_of(id);
        let mut signed = b"benixos-d1 v4 seal key\0".to_vec();
        signed.extend_from_slice(&self.realm_id);
        signed.extend_from_slice(tag.as_bytes());
        signed.extend_from_slice(&(id.len() as u32).to_be_bytes());
        signed.extend_from_slice(id.as_bytes());
        signed.extend_from_slice(&challenge);
        signed.extend_from_slice(public.as_bytes());
        SealKeyAttestation {
            identity_pub: identity.verifying_key().to_bytes(),
            signature: identity.sign(&signed).to_bytes(),
        }
    }

    /// Enrol `id` under `public` the way a real device would: the steward issues a challenge, the device attests its own
    /// seal key with its identity key for that challenge, and the steward checks the attestation against the realm's
    /// roster.
    pub fn enrol(
        &self,
        st: &mut PartitionState,
        id: &str,
        public: DeviceSealPublic,
    ) -> D1Result<()> {
        let challenge = self.challenge(st, id)?;
        let attestation = self.attest(st.tag(), id, challenge, &public)?;
        st.enroll(
            &self.key,
            &self.roster(),
            id,
            &challenge,
            public,
            &attestation,
        )
    }

    /// Re-enrol the enrolled device `id` under a new `public` key, the way a real device would (a fresh challenge, an
    /// attestation answering it).
    pub fn re_enrol(
        &self,
        st: &mut PartitionState,
        id: &str,
        public: DeviceSealPublic,
    ) -> D1Result<()> {
        let challenge = self.challenge(st, id)?;
        let attestation = self.attest(st.tag(), id, challenge, &public)?;
        st.re_enroll(
            &self.key,
            &self.roster(),
            id,
            &challenge,
            public,
            &attestation,
        )
    }

    /// A second steward under the same realm root and a different realm key (so the same partition name has another tag),
    /// certified as serial 2: a device that pins the root and holds that certificate accepts grants from either.
    pub fn sibling(&self) -> Self {
        Self {
            realm: realm(),
            root: self.root.clone(),
            realm_id: self.realm_id,
            key: certified(&self.root, &self.realm_id, 2),
            identities: RefCell::new(BTreeMap::new()),
        }
    }

    /// The same realm root re-keyed: a new realm id, a new realm key and a new certified steward, as a realm re-key that
    /// keeps its root key would have them.
    pub fn rekeyed(&self) -> Self {
        let realm_id = new_realm_id();
        Self {
            realm: realm(),
            root: self.root.clone(),
            realm_id,
            key: certified(&self.root, &realm_id, 1),
            identities: RefCell::new(self.identities.borrow().clone()),
        }
    }

    /// The pinned anchor every device of this realm holds.
    pub fn vk(&self) -> RealmRoot {
        RealmRoot::new(&self.root.verifying_key(), self.realm_id).unwrap()
    }

    /// The certificate facts a device of this realm holds once it has been given the steward's certificate.
    pub fn certs(&self) -> CertStore {
        let mut store = CertStore::new(self.vk());
        store.add_certificate(self.key.cert()).unwrap();
        store
    }

    /// The realm root's revocation of certificate `serial`, naming `successor` (done offline in a real realm).
    pub fn revocation(&self, serial: u32, successor: u32) -> StewardCertRevocation {
        StewardCertRevocation::issue(&self.root, &self.realm_id, serial, successor)
    }

    /// A device's keyring that pins this realm's root and holds the steward's certificate (as at setup).
    pub fn keyring(&self, seal_key: DeviceSealKey) -> DeviceKeyring {
        let mut ring = DeviceKeyring::new(seal_key, self.vk());
        ring.add_certificate(self.key.cert()).unwrap();
        ring
    }

    /// `person:<id>/private` under this steward's realm.
    pub fn private(&self, id: &str) -> PartitionState {
        state(&self.realm, PartitionKind::person_private(id).unwrap())
    }

    /// Any partition kind under this steward's realm.
    pub fn state_of(&self, kind: PartitionKind) -> PartitionState {
        state(&self.realm, kind)
    }

    /// `household/stewardship` under this steward's realm.
    pub fn stewardship(&self) -> PartitionState {
        state(&self.realm, PartitionKind::HouseholdStewardship)
    }

    /// A device generates its own seal key; the steward sees only the public half, enrols it in `st`, and grants it every
    /// epoch up to the current one. The returned keyring is everything that device ever holds.
    pub fn onboard(&self, st: &mut PartitionState, id: &str) -> DeviceKeyring {
        let mut ring = self.keyring(DeviceSealKey::generate().unwrap());
        self.enrol(st, id, ring.public()).unwrap();
        for epoch in 1..=st.epoch_id() {
            let g = st
                .grant_epoch(&self.realm, &self.key, LEDGER, id, epoch)
                .unwrap();
            assert_eq!(ring.accept(&g).unwrap(), GrantOutcome::Accepted);
        }
        ring
    }
}

/// A device the tests treat as removed once it has been revoked, together with **everything it legitimately held**.
///
/// The point of this type is that a negative test cannot accidentally hand the adversary a subset of its real holdings
/// (or more than them). It holds:
///
/// - its X25519 seal key (the bytes the test keeps, as well as the copy inside the keyring);
/// - its Ed25519 writer key;
/// - every grant ever addressed to it, and the epoch key each one opens to;
/// - its keyring (what the real API gives a device);
/// - every public artefact it could fetch from a custodian (grants for other devices, blocks, records).
///
/// [`Adversary::try_open`] then tries a block with every one of those secrets, and with every 32-byte run of every artefact
/// it holds, used as an epoch key and as a realm key.
pub struct Adversary {
    pub id: String,
    pub ring: DeviceKeyring,
    pub seal_key: DeviceSealKey,
    pub writer_key: SigningKey,
    /// Every grant addressed to this device, in delivery order.
    pub grants: Vec<EpochGrant>,
    certs: CertStore,
    public: Vec<Vec<u8>>,
}

impl Steward {
    /// Enrol a new device in `st` and grant it every epoch up to the current one, returning everything it now holds.
    pub fn adversary(&self, st: &mut PartitionState, id: &str) -> Adversary {
        let seed = *DeviceSealKey::generate().unwrap().to_bytes();
        let seal_key = DeviceSealKey::from_bytes(seed);
        let mut ring = self.keyring(DeviceSealKey::from_bytes(seed));
        self.enrol(st, id, ring.public()).unwrap();
        let mut grants = Vec::new();
        for e in 1..=st.epoch_id() {
            let g = st
                .grant_epoch(&self.realm, &self.key, LEDGER, id, e)
                .unwrap();
            assert_eq!(ring.accept(&g).unwrap(), GrantOutcome::Accepted);
            grants.push(g);
        }
        Adversary {
            id: id.to_string(),
            ring,
            seal_key,
            writer_key: signer(),
            grants,
            certs: self.certs(),
            public: Vec::new(),
        }
    }
}

impl Adversary {
    /// Receive the grants of a rotation: the device tries every one, keeps the ones addressed to it, and every grant, as
    /// a public artefact, is something it can read. Returns how many were addressed to it.
    pub fn receive(&mut self, rot: &RotationGrants) -> usize {
        let mut n = 0;
        for g in &rot.grants {
            self.public.push(g.to_canonical_bytes());
            if self.ring.accept(g).unwrap() == GrantOutcome::Accepted {
                self.grants.push(g.clone());
                n += 1;
            }
        }
        n
    }

    /// A public artefact (a block, a record, any stored bytes) the device can fetch.
    pub fn observe(&mut self, bytes: Vec<u8>) {
        self.public.push(bytes);
    }

    pub fn observe_block(&mut self, block: &D1Block) {
        self.observe(block.to_canonical_bytes());
    }

    /// Every epoch key this device obtained by opening a grant addressed to it.
    pub fn epoch_keys(&self) -> Vec<KEpoch> {
        self.grants
            .iter()
            .map(|g| {
                g.open(&self.certs, &self.seal_key)
                    .unwrap()
                    .expect("a grant the device holds is addressed to it")
                    .key
            })
            .collect()
    }

    /// Every 32-byte secret the device holds: seal key, writer key and each epoch key.
    pub fn secrets(&self) -> Vec<[u8; 32]> {
        let mut out = vec![*self.seal_key.to_bytes(), self.writer_key.to_bytes()];
        out.extend(self.epoch_keys().iter().map(|k| *k.as_bytes()));
        out
    }

    /// Every byte string the device holds, secret or public (for "does this value appear anywhere" scans).
    pub fn everything(&self) -> Vec<Vec<u8>> {
        let mut out: Vec<Vec<u8>> = self.secrets().iter().map(|s| s.to_vec()).collect();
        out.extend(self.grants.iter().map(|g| g.to_canonical_bytes()));
        out.push(self.id.clone().into_bytes());
        out.extend(self.public.iter().cloned());
        out.push(format!("{:?}", self.ring).into_bytes());
        out
    }

    /// Try to open `block` with everything held: the keyring, then every held secret used as an epoch key and as a realm
    /// key. `Some(plaintext)` means the device could read it.
    pub fn try_open(&self, block: &D1Block) -> Option<Vec<u8>> {
        if let Ok(p) = self.ring.open(block) {
            return Some(p.to_vec());
        }
        // Every secret it holds, and every 32-byte run of every artefact it can see (a key that leaked into a stored
        // artefact is found wherever it sits).
        let mut candidates = self.secrets();
        for blob in self.everything() {
            candidates.extend(blob.windows(32).map(|w| <[u8; 32]>::try_from(w).unwrap()));
        }
        for s in candidates {
            if let Ok(p) = block.open(&KEpoch::from_bytes(s)) {
                return Some(p.to_vec());
            }
            if let Ok(p) = block.open_with_realm(&KRealm::from_bytes(s)) {
                return Some(p.to_vec());
            }
        }
        None
    }
}

/// Does `hay` contain `needle` as a contiguous run?
pub fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// Offer `ring` every grant of a rotation (the delivery step): it keeps the ones addressed to it. Returns how many.
pub fn deliver(ring: &mut DeviceKeyring, rot: &RotationGrants) -> usize {
    ring.accept_all(&rot.grants).unwrap().accepted
}

// ---- the secret store: writer keys, writer lists and a fresh floor ---------------------------------------------------

/// The unix time the tests treat as "now".
pub const NOW: u64 = 1_800_000_000;

/// A device's writer key for the partition labelled `tag` at generation 0, from a root made of `seed` bytes.
pub fn writer_key(realm_id: &[u8; 32], tag: &PartitionTag, seed: u8) -> WriterKey {
    derive_writer_key(&DeviceRoot::from_bytes([seed; 32]), realm_id, tag, 0)
}

pub fn pubkey(k: &WriterKey) -> [u8; 32] {
    k.public().to_bytes()
}

impl Steward {
    /// The steward's list of `writers` for `(st, epoch)`.
    pub fn list(&self, st: &PartitionState, epoch: u64, writers: &[&WriterKey]) -> WriterList {
        let keys: Vec<[u8; 32]> = writers.iter().map(|w| pubkey(w)).collect();
        WriterList::issue(&self.key, &self.realm_id, st.tag(), epoch, &keys).unwrap()
    }

    /// An empty secret store for `st` that trusts this realm, holding the steward's certificate.
    pub fn secret_store(&self, st: &PartitionState) -> SecretStore {
        SecretStore::new(st, self.certs())
    }

    /// A secret store with the epoch-1 list naming `writers`.
    pub fn secret_store_with(&self, st: &PartitionState, writers: &[&WriterKey]) -> SecretStore {
        let mut store = self.secret_store(st);
        store.add_writer_list(&self.list(st, 1, writers)).unwrap();
        store
    }
}

/// A floor for the partition at `epoch`, issued just now, for a device at home.
pub fn fresh(st: &PartitionState, epoch: u64) -> Freshness {
    Freshness {
        floor: EpochFloor {
            tag: *st.tag(),
            epoch,
            ledger_seq: 1,
            issued_at: NOW,
        },
        now: NOW,
        at_home: true,
    }
}

/// A record signed by hand with a raw Ed25519 key, for tests that need one without the `test-support` feature.
#[allow(clippy::too_many_arguments)]
pub fn hand_signed_record(
    signer: &SigningKey,
    tag: &PartitionTag,
    key_id: [u8; KEY_ID_LEN],
    rev: u64,
    epoch: u64,
    wseq: u64,
    parents: &[[u8; 32]],
    target_block_hash: [u8; 32],
) -> CasUpdate {
    use ed25519_dalek::Signer;
    let mut record = CasUpdate {
        tag: *tag,
        key_id,
        rev,
        epoch,
        wseq,
        parents: parents.to_vec(),
        target_block_hash,
        writer_pub: signer.verifying_key().to_bytes(),
        signature: [0u8; 64],
    };
    record.signature = signer.sign(&record.signing_bytes()).to_bytes();
    record
}

/// The install marker of the unit [`test_unit`] makes.
pub const TEST_UNIT_ID: [u8; 16] = [0xab; 16];

/// A fixed unit (its secrets, with the install marker [`TEST_UNIT_ID`]) for tests that make and reopen outboxes.
pub fn test_unit() -> DeviceSecrets {
    let mut bytes = vec![DEVICE_SECRETS_VERSION];
    bytes.extend_from_slice(&[7u8; 32]);
    bytes.extend_from_slice(&[9u8; 32]);
    bytes.extend_from_slice(&TEST_UNIT_ID);
    bytes.extend_from_slice(&0u32.to_be_bytes());
    DeviceSecrets::from_bytes(&bytes).unwrap()
}

/// The outbox of [`test_unit`] kept in `disk`: made if `disk` holds none, opened (as an installed unit) if it does.
pub fn outbox_for<D: Durable>(disk: D) -> D1Result<Outbox<D>> {
    let unit = test_unit();
    if disk.load()?.is_none() {
        Outbox::create(disk, &unit)
    } else {
        Outbox::open(disk, &unit, Some(&unit.install_marker()))
    }
}

/// A new outbox for [`test_unit`] in memory.
pub fn new_outbox() -> Outbox<MemoryDurable> {
    outbox_for(MemoryDurable::new()).unwrap()
}

/// A new outbox for [`test_unit`] with its bounds lowered: unpublished writes, counters, and bytes of unpublished writes.
pub fn outbox_with_limits(
    max_unpublished: usize,
    max_counters: usize,
    max_bytes: usize,
) -> Outbox<MemoryDurable> {
    let unit = test_unit();
    let disk = MemoryDurable::new();
    Outbox::create(disk.clone(), &unit).unwrap();
    Outbox::open_with_limits(
        disk,
        &unit,
        Some(&unit.install_marker()),
        max_unpublished,
        max_counters,
        max_bytes,
    )
    .unwrap()
}

/// [`test_unit`] with writer generation 0 recorded for the partition labelled `tag`: the secrets a unit signs with. Its
/// install marker is [`test_unit`]'s, so it belongs to the outbox [`new_outbox`] makes.
pub fn granted(tag: &PartitionTag) -> DeviceSecrets {
    let mut unit = test_unit();
    unit.record_gen_persisted(*tag, 0, |_| Ok(())).unwrap();
    unit
}
