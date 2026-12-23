//! Identity-attested seal keys: how the steward knows an X25519 seal public key belongs to the device it is enrolling.
//!
//! A device holds two keys: an Ed25519 **identity** key (what the realm's roster knows it by) and the X25519 **seal**
//! key epoch grants are sealed to. At enrolment the device signs its seal public key with its identity key:
//!
//! ```text
//! signed      = "benixos-d1 v4 seal key\0" || realm_id(32) || partition_tag(16) || lp(device_id) || challenge(16)
//!               || seal_pub(32)
//! attestation = identity_pub(32) || Ed25519(identity_sk, signed)(64)             (96 bytes)
//! ```
//!
//! An attestation **names the partition** it is for (`partition_tag`), **names the device** (`lp(device_id)`) and carries a
//! **freshness** value, `challenge`: 128 random bits the steward issued to that device, in that partition, for this
//! enrolment ([`super::partition::PartitionState::issue_enrol_challenge`]). For each device id the steward of a partition
//! keeps at most one outstanding challenge: issuing a new one replaces it, and a successful enrolment consumes it. It takes
//! an attestation only if its challenge is the outstanding one, so an attestation is good once, for one device, in one
//! partition, for the enrolment the steward asked for. An older one (a replay, or one kept from an earlier enrolment) is
//! refused, and so is one made for another partition. The challenge is random, so it cannot be guessed or signed ahead of
//! time by whoever briefly holds the device's identity key; it is not a clock or a counter, and nothing here reads a time.
//!
//! The steward refuses to enrol a seal key unless all of these hold ([`super::partition::PartitionState::enroll`]):
//!
//! * the realm's roster lists `identity_pub` as the identity key of the device being enrolled ([`IdentityRoster`]);
//! * the signature verifies (strictly) under that key, for this realm, this partition, this device id, the challenge the
//!   steward issued and exactly this seal public key;
//! * the seal public key is one HPKE can seal to, in its one canonical encoding ([`DeviceSealPublic::validate`]).
//!
//! Binding the realm id into the signed bytes means an attestation made for one realm is no use in another, binding the
//! partition tag means one made for a partition is no use in another partition of the same realm, and binding the
//! device id means one made for a device is no use for another device, even one the same identity key is listed under.
//!
//! The other direction (the device trusting the steward) is the pinned realm root, see [`super::cert`].

use super::block::MAX_DEVICE_ID_LEN;
use super::cert::REALM_ID_LEN;
use super::crypto::{put_lp, strict_verifying_key, Reader};
use super::error::{D1Error, D1Result};
use super::keys::PartitionTag;
use super::seal::DeviceSealPublic;
use ed25519_dalek::{Signature, Signer, SigningKey};
use std::collections::BTreeMap;

/// Bytes of an enrolment challenge: 128 random bits.
pub const ENROL_CHALLENGE_LEN: usize = 16;
/// A steward-issued enrolment challenge. See [`super::partition::PartitionState::issue_enrol_challenge`].
pub type EnrolChallenge = [u8; ENROL_CHALLENGE_LEN];
/// Bytes of an attestation in its wire form.
pub const SEAL_KEY_ATTESTATION_LEN: usize = 32 + 64;
const CTX_ATTEST: &[u8] = b"benixos-d1 v4 seal key\0";

/// What the realm knows about its devices, as far as enrolment needs: the identity public key of a device. The
/// consumer adapts its own roster (for example the identity layer's) to this; this crate depends on none.
pub trait IdentityRoster {
    /// The Ed25519 identity public key the roster lists for `device_id`, or `None` if it lists no such device.
    fn identity_key(&self, device_id: &str) -> Option<[u8; 32]>;
}

impl IdentityRoster for BTreeMap<String, [u8; 32]> {
    fn identity_key(&self, device_id: &str) -> Option<[u8; 32]> {
        self.get(device_id).copied()
    }
}

impl<T: IdentityRoster + ?Sized> IdentityRoster for &T {
    fn identity_key(&self, device_id: &str) -> Option<[u8; 32]> {
        (**self).identity_key(device_id)
    }
}

/// A device's identity-key signature over its seal public key, for one realm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealKeyAttestation {
    pub identity_pub: [u8; 32],
    pub signature: [u8; 64],
}

/// A device id the realm can enrol: 1 to [`MAX_DEVICE_ID_LEN`] bytes.
pub(crate) fn check_device_id(device_id: &str) -> D1Result<()> {
    if device_id.is_empty() || device_id.len() > MAX_DEVICE_ID_LEN {
        return Err(D1Error::MalformedBlock(
            "device id length out of range".into(),
        ));
    }
    Ok(())
}

fn signing_bytes(
    realm_id: &[u8; REALM_ID_LEN],
    tag: &PartitionTag,
    device_id: &str,
    challenge: &EnrolChallenge,
    seal_pub: &DeviceSealPublic,
) -> Vec<u8> {
    let mut out = CTX_ATTEST.to_vec();
    out.extend_from_slice(realm_id);
    out.extend_from_slice(tag.as_bytes());
    put_lp(&mut out, device_id.as_bytes());
    out.extend_from_slice(challenge);
    out.extend_from_slice(seal_pub.as_bytes());
    out
}

impl SealKeyAttestation {
    /// Sign `seal_pub` for device `device_id` of realm `realm_id`, to enrol in the partition labelled `tag`, answering the
    /// challenge the steward of that partition issued, with the device's identity key. Done on the device. A seal key that could not be enrolled anyway, or a device id the realm
    /// cannot enrol, is refused here, so a device never attests what the steward will not take.
    pub fn sign(
        identity: &SigningKey,
        realm_id: &[u8; REALM_ID_LEN],
        tag: &PartitionTag,
        device_id: &str,
        challenge: &EnrolChallenge,
        seal_pub: &DeviceSealPublic,
    ) -> D1Result<Self> {
        check_device_id(device_id)?;
        seal_pub.validate()?;
        Ok(Self {
            identity_pub: identity.verifying_key().to_bytes(),
            signature: identity
                .sign(&signing_bytes(
                    realm_id, tag, device_id, challenge, seal_pub,
                ))
                .to_bytes(),
        })
    }

    /// Check the attestation for `seal_pub` of device `device_id` in realm `realm_id`, for the partition labelled `tag`,
    /// made for `challenge`: the identity
    /// key is a canonical full-order Ed25519 key, the signature verifies strictly, and the seal key is enrollable. This
    /// says nothing about whether the realm knows the identity or whether the challenge is the one the steward has
    /// outstanding; those checks are the caller's ([`super::partition::PartitionState::enroll`]).
    pub fn verify(
        &self,
        realm_id: &[u8; REALM_ID_LEN],
        tag: &PartitionTag,
        device_id: &str,
        challenge: &EnrolChallenge,
        seal_pub: &DeviceSealPublic,
    ) -> D1Result<()> {
        check_device_id(device_id)?;
        seal_pub.validate()?;
        let identity = strict_verifying_key(&self.identity_pub)?;
        identity
            .verify_strict(
                &signing_bytes(realm_id, tag, device_id, challenge, seal_pub),
                &Signature::from_bytes(&self.signature),
            )
            .map_err(|_| D1Error::BadSignature)
    }

    /// The 96 wire bytes: identity key, then signature.
    pub fn to_bytes(&self) -> [u8; SEAL_KEY_ATTESTATION_LEN] {
        let mut out = [0u8; SEAL_KEY_ATTESTATION_LEN];
        out[..32].copy_from_slice(&self.identity_pub);
        out[32..].copy_from_slice(&self.signature);
        out
    }

    /// Strict parse: exactly 96 bytes. Parsing proves nothing; call [`SealKeyAttestation::verify`].
    pub fn from_bytes(bytes: &[u8]) -> D1Result<Self> {
        let mut r = Reader::new(bytes);
        let a = Self {
            identity_pub: r.array()?,
            signature: r.array()?,
        };
        r.finish()?;
        Ok(a)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::d1::keys::PARTITION_TAG_LEN;
    use crate::d1::seal::DeviceSealKey;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    fn identity() -> SigningKey {
        SigningKey::from_bytes(&[0x44; 32])
    }

    /// A realm id independent of every key (the one the certificate vectors use).
    fn realm_id() -> [u8; 32] {
        std::array::from_fn(|i| 0x80 + i as u8)
    }

    /// The partition the vectors are for, and another one.
    fn tag_a() -> PartitionTag {
        PartitionTag::from_bytes(std::array::from_fn(|i| 0xa0 + i as u8))
    }

    /// The challenge the vectors answer, and another one.
    fn c1() -> EnrolChallenge {
        std::array::from_fn(|i| 0xc0 + i as u8)
    }

    fn c2() -> EnrolChallenge {
        std::array::from_fn(|i| 0xd0 + i as u8)
    }

    fn tag_b() -> PartitionTag {
        PartitionTag::from_bytes(std::array::from_fn(|i| 0xb0 + i as u8))
    }

    fn seal_pub() -> DeviceSealPublic {
        DeviceSealKey::from_bytes([0x33; 32]).public()
    }

    fn sign(device: &str, challenge: &EnrolChallenge) -> SealKeyAttestation {
        SealKeyAttestation::sign(
            &identity(),
            &realm_id(),
            &tag_a(),
            device,
            challenge,
            &seal_pub(),
        )
        .unwrap()
    }

    // Produced by a separate program (Ed25519 checked against a pure-Python RFC 8032 implementation, the layout in the
    // module docs built by hand): identity seed 0x44 * 32, realm id 0x80 ..= 0x9f (independent of every key), partition
    // tag 0xa0 ..= 0xaf, seal key the public key of 0x33 * 32; device `venus`, challenge 0xc0 ..= 0xcf; then the same for
    // device `earth`, for the challenge 0xd0 ..= 0xdf, and for the partition tag 0xb0 ..= 0xbf. The expected bytes cover
    // these two device names, so the test keeps them.
    const KAT: &str = "d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c48e5bef55064c00e77b9a1191f23a6b2f347986f07319d8983a26e581ee125163c8195743e7b8e56b232122b30374842db0c80e6941fc486e1d070e1ef685f8c05";
    const KAT_OTHER_DEVICE: &str = "d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c48b5a23b82bf1db330a667675ddd79a15efa035f70ea88f5693612718d2308dd8295fe6de902657bf18ed31d666108c54baa17498ec531f9eae506f23782cb4805";
    const KAT_OTHER_PARTITION: &str = "d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c48775b62d0425871189477c8862078c9d0c7c6c9bf527bbfaaae43f3ca2d5f58c956d4e46a99e8aafd1e5be3cc7c46ac1389a9ead956d618fa8d7b7c5e7bb99f0e";
    const KAT_OTHER_CHALLENGE: &str = "d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c48ac1311fc5a4b9409962af2d221bf94defa16f11266792044a88668e9ba2baef0e5a4db0d95f627b9e39ca6630b0c2abc108dda4cf453e62e5d4e48eb60df270a";
    // The same message signed with a small-order R (the identity point): a lenient verifier accepts it.
    const SMALL_ORDER_R_SIG: &str = "0100000000000000000000000000000000000000000000000000000000000000cbcea016129b8efbc173793cc6be54b7c8232c8245674611ecc872da6eafa608";

    #[test]
    fn the_known_answer_attestations() {
        let a = sign("venus", &c1());
        assert_eq!(a.to_bytes().as_slice(), h(KAT));
        assert_eq!(a.to_bytes().len(), SEAL_KEY_ATTESTATION_LEN);
        let parsed = SealKeyAttestation::from_bytes(&h(KAT)).unwrap();
        assert_eq!(parsed, a);
        parsed
            .verify(&realm_id(), &tag_a(), "venus", &c1(), &seal_pub())
            .unwrap();
        assert_eq!(
            sign("earth", &c1()).to_bytes().as_slice(),
            h(KAT_OTHER_DEVICE)
        );
        assert_eq!(
            sign("venus", &c2()).to_bytes().as_slice(),
            h(KAT_OTHER_CHALLENGE)
        );
        let for_b = SealKeyAttestation::sign(
            &identity(),
            &realm_id(),
            &tag_b(),
            "venus",
            &c1(),
            &seal_pub(),
        )
        .unwrap();
        assert_eq!(for_b.to_bytes().as_slice(), h(KAT_OTHER_PARTITION));
        for_b
            .verify(&realm_id(), &tag_b(), "venus", &c1(), &seal_pub())
            .unwrap();
    }

    #[test]
    fn it_binds_the_realm_the_device_the_challenge_the_seal_key_and_the_identity() {
        let a = sign("device-a", &c1());
        let ok = |realm: &[u8; 32],
                  device: &str,
                  challenge: &EnrolChallenge,
                  seal: &DeviceSealPublic| {
            a.verify(realm, &tag_a(), device, challenge, seal)
        };
        ok(&realm_id(), "device-a", &c1(), &seal_pub()).unwrap();
        // Another partition of the same realm refuses it too, and so does a tag that differs in one bit only.
        assert_eq!(
            a.verify(&realm_id(), &tag_b(), "device-a", &c1(), &seal_pub())
                .unwrap_err(),
            D1Error::BadSignature
        );
        for bit in 0..PARTITION_TAG_LEN * 8 {
            let mut bytes = *tag_a().as_bytes();
            bytes[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(
                a.verify(
                    &realm_id(),
                    &PartitionTag::from_bytes(bytes),
                    "device-a",
                    &c1(),
                    &seal_pub()
                )
                .unwrap_err(),
                D1Error::BadSignature,
                "tag bit {bit}"
            );
        }
        // Another realm, another device (including a prefix or an extension of the name), another challenge, another
        // seal key: each alone refuses it.
        assert_eq!(
            ok(&[9; 32], "device-a", &c1(), &seal_pub()).unwrap_err(),
            D1Error::BadSignature
        );
        for device in ["device-b", "venu", "venus2", "Venus", "v"] {
            assert_eq!(
                ok(&realm_id(), device, &c1(), &seal_pub()).unwrap_err(),
                D1Error::BadSignature,
                "{device}"
            );
        }
        // Another challenge: a different random value, all zeros, all ones, the same bytes reversed, and every single bit of
        // the right one flipped.
        let mut others = vec![c2(), [0u8; 16], [0xff; 16]];
        others.push(std::array::from_fn(|i| c1()[15 - i]));
        for bit in 0..ENROL_CHALLENGE_LEN * 8 {
            let mut flipped = c1();
            flipped[bit / 8] ^= 1 << (bit % 8);
            others.push(flipped);
        }
        for challenge in others {
            assert_eq!(
                ok(&realm_id(), "device-a", &challenge, &seal_pub()).unwrap_err(),
                D1Error::BadSignature,
                "{}",
                hex::encode(challenge)
            );
        }
        let other = DeviceSealKey::from_bytes([0x34; 32]).public();
        assert_eq!(
            ok(&realm_id(), "device-a", &c1(), &other).unwrap_err(),
            D1Error::BadSignature
        );
        // Every bit of the 96 bytes.
        let bytes = a.to_bytes();
        for i in 0..bytes.len() {
            let mut t = bytes;
            t[i] ^= 1;
            let t = SealKeyAttestation::from_bytes(&t).unwrap();
            assert!(
                t.verify(&realm_id(), &tag_a(), "device-a", &c1(), &seal_pub())
                    .is_err(),
                "byte {i}"
            );
        }
        // Another identity's signature under the first identity's name.
        let mut swapped = a.clone();
        swapped.signature = SealKeyAttestation::sign(
            &SigningKey::from_bytes(&[0x45; 32]),
            &realm_id(),
            &tag_a(),
            "device-a",
            &c1(),
            &seal_pub(),
        )
        .unwrap()
        .signature;
        assert_eq!(
            swapped
                .verify(&realm_id(), &tag_a(), "device-a", &c1(), &seal_pub())
                .unwrap_err(),
            D1Error::BadSignature
        );
        // A signature made without the domain string, or over another field order, is not an attestation.
        let mut raw = Vec::new();
        raw.extend_from_slice(&realm_id());
        raw.extend_from_slice(seal_pub().as_bytes());
        let bare = SealKeyAttestation {
            identity_pub: a.identity_pub,
            signature: identity().sign(&raw).to_bytes(),
        };
        assert!(bare
            .verify(&realm_id(), &tag_a(), "device-a", &c1(), &seal_pub())
            .is_err());
    }

    #[test]
    fn the_signature_is_verified_strictly() {
        use ed25519_dalek::Verifier;
        // A signature only the key's holder can make: R is the identity point (small order) and s = k * a. It satisfies the
        // verification equation, so a non-strict verifier accepts it; a strict one refuses a small-order R. Made by a separate
        // program from the specification.
        let sig: [u8; 64] = h(SMALL_ORDER_R_SIG).try_into().unwrap();
        let message = signing_bytes(&realm_id(), &tag_a(), "venus", &c1(), &seal_pub());
        let identity_pub = identity().verifying_key();
        assert!(
            identity_pub
                .verify(&message, &Signature::from_bytes(&sig))
                .is_ok(),
            "control: the lenient check accepts this signature"
        );
        let a = SealKeyAttestation {
            identity_pub: identity_pub.to_bytes(),
            signature: sig,
        };
        assert_eq!(
            a.verify(&realm_id(), &tag_a(), "venus", &c1(), &seal_pub())
                .unwrap_err(),
            D1Error::BadSignature
        );
    }

    #[test]
    fn the_wire_form_is_exactly_ninety_six_bytes() {
        let bytes = sign("device-a", &c1()).to_bytes();
        for cut in [0, 1, 95] {
            assert!(SealKeyAttestation::from_bytes(&bytes[..cut]).is_err());
        }
        let mut longer = bytes.to_vec();
        longer.push(0);
        assert!(SealKeyAttestation::from_bytes(&longer).is_err());
    }

    #[test]
    fn a_seal_key_that_cannot_be_enrolled_is_neither_signed_nor_verified() {
        for bad in [[0u8; 32], {
            let mut one = [0u8; 32];
            one[0] = 1;
            one
        }] {
            let bad = DeviceSealPublic::from_bytes(bad);
            assert!(matches!(
                SealKeyAttestation::sign(
                    &identity(),
                    &realm_id(),
                    &tag_a(),
                    "device-a",
                    &c1(),
                    &bad
                ),
                Err(D1Error::InvalidKey(_))
            ));
            // Even a valid signature over it (made by hand) is refused by the verifier.
            let forced = SealKeyAttestation {
                identity_pub: identity().verifying_key().to_bytes(),
                signature: identity()
                    .sign(&signing_bytes(
                        &realm_id(),
                        &tag_a(),
                        "device-a",
                        &c1(),
                        &bad,
                    ))
                    .to_bytes(),
            };
            assert!(matches!(
                forced.verify(&realm_id(), &tag_a(), "device-a", &c1(), &bad),
                Err(D1Error::InvalidKey(_))
            ));
        }
    }

    #[test]
    fn a_device_id_the_realm_cannot_enrol_is_neither_signed_nor_verified() {
        let long = "x".repeat(MAX_DEVICE_ID_LEN + 1);
        let longest = "x".repeat(MAX_DEVICE_ID_LEN);
        for bad in ["", long.as_str()] {
            assert!(SealKeyAttestation::sign(
                &identity(),
                &realm_id(),
                &tag_a(),
                bad,
                &c1(),
                &seal_pub()
            )
            .is_err());
            let forced = SealKeyAttestation {
                identity_pub: identity().verifying_key().to_bytes(),
                signature: identity()
                    .sign(&signing_bytes(
                        &realm_id(),
                        &tag_a(),
                        bad,
                        &c1(),
                        &seal_pub(),
                    ))
                    .to_bytes(),
            };
            assert!(forced
                .verify(&realm_id(), &tag_a(), bad, &c1(), &seal_pub())
                .is_err());
        }
        let a = SealKeyAttestation::sign(
            &identity(),
            &realm_id(),
            &tag_a(),
            &longest,
            &c1(),
            &seal_pub(),
        )
        .unwrap();
        a.verify(&realm_id(), &tag_a(), &longest, &c1(), &seal_pub())
            .unwrap();
    }

    #[test]
    fn a_small_order_or_non_canonical_identity_key_is_refused() {
        let a = sign("device-a", &c1());
        for k in [
            [0u8; 32],
            h("0100000000000000000000000000000000000000000000000000000000000000")
                .try_into()
                .unwrap(),
            h("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
                .try_into()
                .unwrap(),
            h("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
                .try_into()
                .unwrap(),
        ] {
            let t = SealKeyAttestation {
                identity_pub: k,
                signature: a.signature,
            };
            assert!(
                matches!(
                    t.verify(&realm_id(), &tag_a(), "device-a", &c1(), &seal_pub()),
                    Err(D1Error::InvalidKey(_))
                ),
                "{}",
                hex::encode(k)
            );
        }
    }

    #[test]
    fn the_roster_adapters() {
        let mut m: BTreeMap<String, [u8; 32]> = BTreeMap::new();
        m.insert("device-a".into(), [7; 32]);
        assert_eq!(m.identity_key("device-a"), Some([7; 32]));
        assert_eq!(m.identity_key("device-b"), None);
        let by_ref: &dyn IdentityRoster = &m;
        assert_eq!((&by_ref).identity_key("device-a"), Some([7; 32]));
    }
}
