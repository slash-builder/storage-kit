//! Per-partition writer keys, and the registration a device presents to have one listed.
//!
//! A device does not sign records with its identity key or its seal key. For each partition it derives a **writer key**
//! from its device root, so that someone who sees stored records cannot tell which writes came from one device, and so
//! that a writer key reveals nothing about the device's other keys:
//!
//! ```text
//! writer_seed = BLAKE3::derive_key("benixos-d1 v4 writer key seed", device_root(32) || realm_id(32) || tag(16) || u32be(gen))
//! writer_sk   = Ed25519 signing key from writer_seed (the seed is zeroized)
//! writer_pub  = its public key
//! ```
//!
//! Every input is fixed-width, so the concatenation is unambiguous. `gen` is the writer generation the steward assigned
//! the device for the partition; it arrives inside the device's grants ([`super::grant::DeviceKeyring::granted_gen`]).
//! The device root is new at every enrolment ([`super::device`]), so a writer key never survives re-enrolment, and the
//! derivation is one-way. **A writer key signs only records and its own proof of possession**, each under its own
//! domain string.
//!
//! ## Registration
//! To have a writer key listed, the device presents
//!
//! ```text
//! reg    = "benixos-d1 v4 writer key reg\0" || realm_id(32) || tag(16) || u32be(gen) || writer_pub(32) || device_seal_pub(32)
//! sig_id = Ed25519(device identity key, reg)
//! pop    = Ed25519(writer key,          "benixos-d1 v4 writer key pop\0" || reg)
//! wire   = realm_id || tag || u32be(gen) || writer_pub || device_seal_pub || sig_id(64) || pop(64)       (244 bytes)
//! ```
//!
//! [`WriterKeyRegistration::verify`] checks the structure and both signatures. Whether the device is in the roster and
//! holds a write grant for the partition, and whether the key has been listed before, are the steward's roster's to
//! decide; this module does not keep one.

use super::cert::REALM_ID_LEN;
use super::crypto::{strict_verifying_key, Reader};
use super::error::{D1Error, D1Result};
use super::keys::{DeviceRoot, PartitionTag, PARTITION_TAG_LEN};
use super::seal::DeviceSealPublic;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::Zeroize;

const CTX_SEED: &str = "benixos-d1 v4 writer key seed";
const CTX_REG: &[u8] = b"benixos-d1 v4 writer key reg\0";
const CTX_POP: &[u8] = b"benixos-d1 v4 writer key pop\0";
/// Bytes of a registration in its wire form.
pub const WRITER_REGISTRATION_LEN: usize = REALM_ID_LEN + PARTITION_TAG_LEN + 4 + 32 + 32 + 64 + 64;

/// One partition's writer key. Zeroizes on drop and prints as `[redacted]`.
pub struct WriterKey(SigningKey);

impl WriterKey {
    /// The public key records signed by this key verify under.
    pub fn public(&self) -> VerifyingKey {
        self.0.verifying_key()
    }

    /// Sign `message` (a record, or the proof of possession, each under its own domain string chosen by the caller).
    pub(crate) fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.0.sign(message).to_bytes()
    }
}

#[cfg(test)]
impl WriterKey {
    /// A writer key from a plain signing key, for tests of the head rule that name their writers.
    pub(crate) fn for_tests(key: SigningKey) -> Self {
        WriterKey(key)
    }
}

impl std::fmt::Debug for WriterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WriterKey([redacted])")
    }
}

/// The writer key of `device_root` for the partition labelled `tag` in realm `realm_id`, at generation `gen`.
pub fn derive_writer_key(
    device_root: &DeviceRoot,
    realm_id: &[u8; REALM_ID_LEN],
    tag: &PartitionTag,
    gen: u32,
) -> WriterKey {
    let mut material = Vec::with_capacity(32 + REALM_ID_LEN + PARTITION_TAG_LEN + 4);
    material.extend_from_slice(device_root.as_bytes());
    material.extend_from_slice(realm_id);
    material.extend_from_slice(tag.as_bytes());
    material.extend_from_slice(&gen.to_be_bytes());
    let mut seed = blake3::derive_key(CTX_SEED, &material);
    material.zeroize();
    let key = SigningKey::from_bytes(&seed);
    seed.zeroize();
    WriterKey(key)
}

/// A device's request to have a writer key listed for a partition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriterKeyRegistration {
    pub realm_id: [u8; REALM_ID_LEN],
    pub tag: PartitionTag,
    pub gen: u32,
    pub writer_pub: [u8; 32],
    pub device_seal_pub: DeviceSealPublic,
    /// The device identity key's signature over the registration.
    pub sig_id: [u8; 64],
    /// The writer key's own signature, proving it holds the private half.
    pub pop: [u8; 64],
}

impl WriterKeyRegistration {
    fn body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(REALM_ID_LEN + PARTITION_TAG_LEN + 4 + 32 + 32);
        out.extend_from_slice(&self.realm_id);
        out.extend_from_slice(self.tag.as_bytes());
        out.extend_from_slice(&self.gen.to_be_bytes());
        out.extend_from_slice(&self.writer_pub);
        out.extend_from_slice(self.device_seal_pub.as_bytes());
        out
    }

    /// `reg`: the message the identity key signs.
    fn reg_bytes(&self) -> Vec<u8> {
        let mut out = CTX_REG.to_vec();
        out.extend_from_slice(&self.body());
        out
    }

    /// The message the writer key signs for its proof of possession.
    fn pop_bytes(&self) -> Vec<u8> {
        let mut out = CTX_POP.to_vec();
        out.extend_from_slice(&self.reg_bytes());
        out
    }

    /// Build and sign a registration on the device: `identity` is its Ed25519 identity key, `writer` the key derived for
    /// `(realm_id, tag, gen)`, and `device_seal_pub` the seal public key it is enrolled under. A seal key that could not
    /// be enrolled is refused.
    pub fn create(
        identity: &SigningKey,
        writer: &WriterKey,
        realm_id: &[u8; REALM_ID_LEN],
        tag: &PartitionTag,
        gen: u32,
        device_seal_pub: &DeviceSealPublic,
    ) -> D1Result<Self> {
        device_seal_pub.validate()?;
        let mut reg = WriterKeyRegistration {
            realm_id: *realm_id,
            tag: *tag,
            gen,
            writer_pub: writer.public().to_bytes(),
            device_seal_pub: *device_seal_pub,
            sig_id: [0u8; 64],
            pop: [0u8; 64],
        };
        reg.sig_id = identity.sign(&reg.reg_bytes()).to_bytes();
        reg.pop = writer.sign(&reg.pop_bytes());
        Ok(reg)
    }

    /// Check the registration for realm `realm_id` against the device identity key the realm's roster lists
    /// (`identity_pub`), and return the writer public key it proposes. Checked, in order: the realm; the identity key and
    /// the writer key are canonical full-order Ed25519 keys (a point of small order, or a second spelling of a key, is
    /// refused); the seal key is usable; the identity signature; the proof of possession. Both signatures are verified
    /// strictly.
    pub fn verify(
        &self,
        realm_id: &[u8; REALM_ID_LEN],
        identity_pub: &[u8; 32],
    ) -> D1Result<VerifyingKey> {
        if self.realm_id != *realm_id {
            return Err(D1Error::InvalidGrant(
                "registration is for another realm".into(),
            ));
        }
        let identity = strict_verifying_key(identity_pub)?;
        let writer = strict_verifying_key(&self.writer_pub)?;
        self.device_seal_pub.validate()?;
        identity
            .verify_strict(&self.reg_bytes(), &Signature::from_bytes(&self.sig_id))
            .map_err(|_| D1Error::BadSignature)?;
        writer
            .verify_strict(&self.pop_bytes(), &Signature::from_bytes(&self.pop))
            .map_err(|_| D1Error::BadSignature)?;
        Ok(writer)
    }

    /// The 244 wire bytes.
    pub fn to_bytes(&self) -> [u8; WRITER_REGISTRATION_LEN] {
        let mut out = self.body();
        out.extend_from_slice(&self.sig_id);
        out.extend_from_slice(&self.pop);
        out.try_into().expect("a registration is 244 bytes")
    }

    /// Strict parse: exactly 244 bytes. Parsing proves nothing; call [`WriterKeyRegistration::verify`].
    pub fn from_bytes(bytes: &[u8]) -> D1Result<Self> {
        let mut r = Reader::new(bytes);
        let reg = Self {
            realm_id: r.array()?,
            tag: PartitionTag::from_bytes(r.array()?),
            gen: r.u32()?,
            writer_pub: r.array()?,
            device_seal_pub: DeviceSealPublic::from_bytes(r.array()?),
            sig_id: r.array()?,
            pop: r.array()?,
        };
        r.finish()?;
        Ok(reg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::d1::seal::DeviceSealKey;
    use ed25519_dalek::Verifier;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    fn seq(start: u8) -> [u8; 32] {
        std::array::from_fn(|i| start.wrapping_add(i as u8))
    }

    fn realm_a() -> [u8; 32] {
        SigningKey::from_bytes(&[0x11; 32])
            .verifying_key()
            .to_bytes()
    }

    fn realm_b() -> [u8; 32] {
        SigningKey::from_bytes(&[0x12; 32])
            .verifying_key()
            .to_bytes()
    }

    fn tag1() -> PartitionTag {
        PartitionTag::from_bytes(std::array::from_fn(|i| 0xa0 + i as u8))
    }

    fn tag2() -> PartitionTag {
        PartitionTag::from_bytes([0x5a; 16])
    }

    fn root(start: u8) -> DeviceRoot {
        DeviceRoot::from_bytes(seq(start))
    }

    fn identity() -> SigningKey {
        SigningKey::from_bytes(&[0x44; 32])
    }

    fn seal_pub() -> DeviceSealPublic {
        DeviceSealKey::from_bytes([0x33; 32]).public()
    }

    // Known answers, produced by a separate program (BLAKE3 and Ed25519 written separately, the layout in the module docs
    // built by hand): the writer public key for each (device root, realm, tag, gen).
    #[test]
    fn writer_key_known_answers() {
        let a5 = DeviceRoot::from_bytes([0xa5; 32]);
        #[rustfmt::skip]
        let cases: [(&DeviceRoot, [u8; 32], PartitionTag, u32, &str); 7] = [
            (&root(0), realm_a(), tag1(), 0, "b1b3b3ef5bd6343060bed682b7d362bf9631c808ba6e8da2f888b659586707f8"),
            (&root(0), realm_a(), tag1(), 1, "01f23b5142085af5fa9b1de3f29633abf88fb0155ad024722804c2a035becc17"),
            (&root(0), realm_a(), tag1(), u32::MAX, "d54080f4024ac4811eae75422eb920f3b53ece7ea5af279efe116dd215b9df4c"),
            (&root(0), realm_a(), tag2(), 0, "364dcb9c3aa5175c8f1077a7b71f767cbf710fd1cac2412d28a582bd07d39e9c"),
            (&root(0), realm_b(), tag1(), 0, "c25ad42738aa81353842de76945855af895903ab612512c15e887ef391b29226"),
            (&root(1), realm_a(), tag1(), 0, "05bd998c84751e329be10b293ecf3947e33cb27abe2f79c850c85513da5c7e29"),
            (&a5, realm_a(), tag1(), 7, "8d4daad41212132bb97569cf2bb7624dd76deefcb7a0d233031d23fa5ad6ee34"),
        ];
        for (device_root, realm, tag, gen, want) in cases {
            let k = derive_writer_key(device_root, &realm, &tag, gen);
            assert_eq!(
                k.public().to_bytes().as_slice(),
                h(want),
                "gen {gen} tag {tag}"
            );
        }
    }

    #[test]
    fn every_input_bit_changes_the_key_and_the_key_is_a_function_of_its_inputs() {
        let (r, realm, tag, gen) = (root(0), realm_a(), tag1(), 5u32);
        let base = derive_writer_key(&r, &realm, &tag, gen).public();
        assert_eq!(derive_writer_key(&r, &realm, &tag, gen).public(), base);
        for bit in 0..256 {
            let mut b = *r.as_bytes();
            b[bit / 8] ^= 1 << (bit % 8);
            assert_ne!(
                derive_writer_key(&DeviceRoot::from_bytes(b), &realm, &tag, gen).public(),
                base
            );
            let mut b = realm;
            b[bit / 8] ^= 1 << (bit % 8);
            assert_ne!(derive_writer_key(&r, &b, &tag, gen).public(), base);
        }
        for bit in 0..128 {
            let mut b = *tag.as_bytes();
            b[bit / 8] ^= 1 << (bit % 8);
            assert_ne!(
                derive_writer_key(&r, &realm, &PartitionTag::from_bytes(b), gen).public(),
                base
            );
        }
        for bit in 0..32 {
            assert_ne!(
                derive_writer_key(&r, &realm, &tag, gen ^ (1 << bit)).public(),
                base
            );
        }
        // Two different partitions, or generations, never share a writer key, so records do not link across them.
        let mut seen = std::collections::BTreeSet::new();
        for t in 0..50u8 {
            for g in 0..5u32 {
                let tag = PartitionTag::from_bytes([t; 16]);
                assert!(seen.insert(derive_writer_key(&r, &realm, &tag, g).public().to_bytes()));
            }
        }
    }

    #[test]
    fn the_writer_key_is_not_the_device_root_the_seed_or_any_seal_key() {
        let r = root(9);
        let k = derive_writer_key(&r, &realm_a(), &tag1(), 0);
        assert_ne!(k.public().to_bytes(), *r.as_bytes());
        assert_ne!(
            k.public().to_bytes(),
            SigningKey::from_bytes(r.as_bytes())
                .verifying_key()
                .to_bytes()
        );
        assert_eq!(format!("{k:?}"), "WriterKey([redacted])");
    }

    // Produced by the same separate program: the registration of the writer key for (root(0), realm_a, tag1, gen 3), by
    // the identity key 0x44 * 32 and the seal key 0x33 * 32. 32 + 16 + 4 + 32 + 32 + 64 + 64 = 244 bytes.
    const REGISTRATION: &str = "\
        d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737a0a1a2a3a4a5a6a7a8a9aaabacadaeaf00000003\
        63dc43698871be543e744558f6320ad948089a24ba131f9ff2a82f3256e6b5107b0d47d93427f8311160781c7c733fd89f88970a\
        ef490d8aa0ee19a4cb8a1b1471d4ec8a063d46790faee537b2f14a93f39d138d5cdd46212330ec440c4f8a4d8185f81c7e8dcc5\
        c39ff970cb3e1325ba3d0a2a2e92070d35f2b8905847ce2016b19ff4eb26be8d22ecfa92221eaccdadf45746c5b31e5d538002c\
        64c69f42734bea122dfdbc0db583acf302dd690fb7186fc99d7c009eeab07800c939cf9604";

    fn registration() -> WriterKeyRegistration {
        let writer = derive_writer_key(&root(0), &realm_a(), &tag1(), 3);
        WriterKeyRegistration::create(&identity(), &writer, &realm_a(), &tag1(), 3, &seal_pub())
            .unwrap()
    }

    fn identity_pub() -> [u8; 32] {
        identity().verifying_key().to_bytes()
    }

    #[test]
    fn the_known_answer_registration() {
        let reg = registration();
        assert_eq!(reg.to_bytes().as_slice(), h(REGISTRATION));
        assert_eq!(reg.to_bytes().len(), WRITER_REGISTRATION_LEN);
        let parsed = WriterKeyRegistration::from_bytes(&h(REGISTRATION)).unwrap();
        assert_eq!(parsed, reg);
        let writer_pub = parsed.verify(&realm_a(), &identity_pub()).unwrap();
        assert_eq!(
            writer_pub,
            derive_writer_key(&root(0), &realm_a(), &tag1(), 3).public()
        );
        assert_eq!(
            hex::encode(writer_pub.to_bytes()),
            "63dc43698871be543e744558f6320ad948089a24ba131f9ff2a82f3256e6b510"
        );
    }

    #[test]
    fn the_registration_binds_everything_and_each_signature_has_its_own_domain() {
        let reg = registration();
        assert!(reg.verify(&realm_b(), &identity_pub()).is_err());
        let other_identity = SigningKey::from_bytes(&[0x45; 32])
            .verifying_key()
            .to_bytes();
        assert_eq!(
            reg.verify(&realm_a(), &other_identity).unwrap_err(),
            D1Error::BadSignature
        );
        // Any bit of the 244 bytes, in any field, breaks it.
        let bytes = reg.to_bytes();
        for i in 0..bytes.len() {
            let mut t = bytes;
            t[i] ^= 1;
            let t = WriterKeyRegistration::from_bytes(&t).unwrap();
            assert!(t.verify(&realm_a(), &identity_pub()).is_err(), "byte {i}");
        }
        // The two signatures are not interchangeable.
        let mut swapped = reg.clone();
        std::mem::swap(&mut swapped.sig_id, &mut swapped.pop);
        assert!(swapped.verify(&realm_a(), &identity_pub()).is_err());
        // The writer key signing the registration body without the proof-of-possession domain is not a proof of possession,
        // and the identity key signing the proof-of-possession message is not an identity signature.
        let writer = derive_writer_key(&root(0), &realm_a(), &tag1(), 3);
        let mut no_domain = reg.clone();
        no_domain.pop = writer.sign(&reg.reg_bytes());
        assert_eq!(
            no_domain.verify(&realm_a(), &identity_pub()).unwrap_err(),
            D1Error::BadSignature
        );
        let mut bare = reg.clone();
        bare.pop = writer.sign(&reg.body());
        assert_eq!(
            bare.verify(&realm_a(), &identity_pub()).unwrap_err(),
            D1Error::BadSignature
        );
        let mut id_on_pop = reg.clone();
        id_on_pop.sig_id = identity().sign(&reg.pop_bytes()).to_bytes();
        assert_eq!(
            id_on_pop.verify(&realm_a(), &identity_pub()).unwrap_err(),
            D1Error::BadSignature
        );
        // A proof of possession by another writer key (the identity key's own say-so is not enough).
        let other_writer = derive_writer_key(&root(1), &realm_a(), &tag1(), 3);
        let mut by_other = reg.clone();
        by_other.pop = other_writer.sign(&reg.pop_bytes());
        assert_eq!(
            by_other.verify(&realm_a(), &identity_pub()).unwrap_err(),
            D1Error::BadSignature
        );
    }

    /// The registration of `writer_pub` and `seal` with the identity signature made over exactly that, as the holder of
    /// the identity key would (so only the checks on the keys themselves can refuse it).
    fn presented(
        mut reg: WriterKeyRegistration,
        writer_pub: [u8; 32],
        seal: DeviceSealPublic,
    ) -> WriterKeyRegistration {
        reg.writer_pub = writer_pub;
        reg.device_seal_pub = seal;
        reg.sig_id = identity().sign(&reg.reg_bytes()).to_bytes();
        reg
    }

    #[test]
    fn a_small_order_or_non_canonical_key_is_never_listed() {
        let reg = registration();
        let small_order = [
            "0100000000000000000000000000000000000000000000000000000000000000",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        ];
        let mut non_canonical = [0xffu8; 32]; // y = p + 3, which the decoder reads as y = 3
        non_canonical[0] = 0xed + 3;
        non_canonical[31] = 0x7f;
        for k in small_order
            .iter()
            .map(|s| h(s))
            .chain([non_canonical.to_vec()])
        {
            let k: [u8; 32] = k.try_into().unwrap();
            let bad = presented(reg.clone(), k, seal_pub());
            assert!(
                matches!(
                    bad.verify(&realm_a(), &identity_pub()),
                    Err(D1Error::InvalidKey(_))
                ),
                "writer {}",
                hex::encode(k)
            );
            // The same refusal for a small-order or non-canonical identity key named by the roster.
            assert!(matches!(
                reg.verify(&realm_a(), &k),
                Err(D1Error::InvalidKey(_))
            ));
        }
        // A seal key that could not be enrolled.
        for seal in [[0u8; 32], {
            let mut one = [0u8; 32];
            one[0] = 1;
            one
        }] {
            let bad = presented(
                reg.clone(),
                reg.writer_pub,
                DeviceSealPublic::from_bytes(seal),
            );
            assert!(matches!(
                bad.verify(&realm_a(), &identity_pub()),
                Err(D1Error::InvalidKey(_))
            ));
            let writer = derive_writer_key(&root(0), &realm_a(), &tag1(), 3);
            assert!(WriterKeyRegistration::create(
                &identity(),
                &writer,
                &realm_a(),
                &tag1(),
                3,
                &DeviceSealPublic::from_bytes(seal)
            )
            .is_err());
        }
    }

    #[test]
    fn both_signatures_are_verified_strictly() {
        // Signatures only the key holder can make, with a small-order R (the identity point): a lenient verifier accepts
        // them, a strict one refuses them. Made by a separate program from the specification.
        let small_order_id: [u8; 64] = h("0100000000000000000000000000000000000000000000000000000000000000565aa2001e557641ff3b373bc787fda854ed94a38e690c34fbf57c044d672a0d").try_into().unwrap();
        let small_order_pop: [u8; 64] = h("0100000000000000000000000000000000000000000000000000000000000000fda42ac884cea1339de65289ffb03abc101844b0a3d0ace61020c18a4d6d7308").try_into().unwrap();
        let reg = registration();
        assert!(identity()
            .verifying_key()
            .verify(&reg.reg_bytes(), &Signature::from_bytes(&small_order_id))
            .is_ok());
        assert!(derive_writer_key(&root(0), &realm_a(), &tag1(), 3)
            .public()
            .verify(&reg.pop_bytes(), &Signature::from_bytes(&small_order_pop))
            .is_ok());
        let mut a = reg.clone();
        a.sig_id = small_order_id;
        assert_eq!(
            a.verify(&realm_a(), &identity_pub()).unwrap_err(),
            D1Error::BadSignature
        );
        let mut b = reg.clone();
        b.pop = small_order_pop;
        assert_eq!(
            b.verify(&realm_a(), &identity_pub()).unwrap_err(),
            D1Error::BadSignature
        );
    }

    #[test]
    fn the_wire_form_is_exactly_244_bytes() {
        let bytes = registration().to_bytes();
        assert_eq!(bytes.len(), 244);
        for cut in [0, 1, 100, 243] {
            assert!(WriterKeyRegistration::from_bytes(&bytes[..cut]).is_err());
        }
        let mut longer = bytes.to_vec();
        longer.push(0);
        assert!(WriterKeyRegistration::from_bytes(&longer).is_err());
        // Field offsets: realm 0..32, tag 32..48, gen 48..52, writer 52..84, seal 84..116, sig_id 116..180, pop 180..244.
        let reg = registration();
        assert_eq!(&bytes[..32], &realm_a());
        assert_eq!(&bytes[32..48], tag1().as_bytes());
        assert_eq!(&bytes[48..52], &3u32.to_be_bytes());
        assert_eq!(&bytes[52..84], &reg.writer_pub);
        assert_eq!(&bytes[84..116], seal_pub().as_bytes());
        assert_eq!(&bytes[116..180], &reg.sig_id);
        assert_eq!(&bytes[180..244], &reg.pop);
    }
}
