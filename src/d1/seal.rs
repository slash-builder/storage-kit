//! Device seal keys and the one HPKE entry point (RFC 9180) D-1 uses to hand a key to a device.
//!
//! A device holds a [`DeviceSealKey`] (X25519); the steward holds only the matching [`DeviceSealPublic`] and seals a
//! `K_epoch` to it. The suite is fixed: DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / ChaCha20-Poly1305, `mode_base`,
//! single-shot, with the `hpke` crate (rust-hpke) and the suite other Kits use for sealing. Nothing here
//! implements a primitive: this module only fixes the suite and maps errors.
//!
//! * The library rejects an all-zero X25519 shared secret (RFC 9180 section 7.1.4) on both the sealing and the opening
//!   side, so a low-order public key or encapsulated key is an error, never a key that is predictable.
//! * `mode_base` does not authenticate the sender. Callers that need that (the epoch-grant record) sign it.
//! * `hpke_seal` draws its ephemeral key from the OS RNG through the library, which panics if the OS RNG fails. That is
//!   the same fail-closed behaviour as every other `SysRng` user; it never proceeds without OS randomness.

use super::crypto::{below_field_prime, random_array};
use super::error::{D1Error, D1Result};
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable};
use zeroize::Zeroizing;

type SealKem = X25519HkdfSha256;
type SealAead = ChaCha20Poly1305;
type SealKdf = HkdfSha256;

/// A device's X25519 public key: what the steward seals epoch keys to. Not secret.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DeviceSealPublic([u8; 32]);

impl DeviceSealPublic {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Check the key is one a device may be enrolled under: exactly one canonical encoding of a key HPKE can actually seal
    /// to.
    ///
    /// * The encoding is canonical: the top bit of the last byte is clear and the `u` coordinate is below
    ///   `p = 2^255 - 19`. X25519 would otherwise read `u + p` (and a set top bit) as the same key, so one key would have
    ///   several encodings.
    /// * No small-order key: the all-zero key, the identity point and the other low-order points give an all-zero
    ///   shared secret, which the library refuses on both sides (RFC 9180 7.1.4). Checked by a throwaway seal, so it can
    ///   never disagree with what a later grant would do.
    pub fn validate(&self) -> D1Result<()> {
        if self.0[31] & 0x80 != 0 || !below_field_prime(&self.0) {
            return Err(D1Error::InvalidKey(
                "device seal public key is not in canonical form".into(),
            ));
        }
        hpke_seal(self, b"benixos-d1 v4 seal key check", &[], &[0u8]).map(|_| ())
    }
}

/// A device's X25519 private key. Zeroizes on drop and prints as `[redacted]`.
pub struct DeviceSealKey(<SealKem as KemTrait>::PrivateKey);

impl DeviceSealKey {
    /// A fresh key from the OS RNG. Any 32 random bytes are a valid X25519 private key (the library clamps them).
    pub fn generate() -> D1Result<Self> {
        let seed = Zeroizing::new(random_array::<32>()?);
        Ok(Self::from_bytes(*seed))
    }

    /// Rebuild a key from the 32 bytes [`DeviceSealKey::to_bytes`] returned (or any 32 bytes).
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        let seed = Zeroizing::new(bytes);
        let sk = <<SealKem as KemTrait>::PrivateKey as Deserializable>::from_bytes(seed.as_slice())
            .expect("every 32-byte string is a valid X25519 private key encoding");
        Self(sk)
    }

    /// The 32 bytes to persist (clamped, as RFC 9180 requires). Round-trips through [`DeviceSealKey::from_bytes`].
    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes().into())
    }

    pub fn public(&self) -> DeviceSealPublic {
        DeviceSealPublic(SealKem::sk_to_pk(&self.0).to_bytes().into())
    }
}

impl std::fmt::Debug for DeviceSealKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeviceSealKey([redacted])")
    }
}

/// HPKE-seal `plaintext` to `to`. Returns `(enc, ciphertext || tag)`. Fails if `to` is not a usable public key (for
/// example an all-zero or other low-order point, which yields an all-zero shared secret).
pub(crate) fn hpke_seal(
    to: &DeviceSealPublic,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> D1Result<([u8; 32], Vec<u8>)> {
    let (enc, ct) = hpke::single_shot_seal::<SealAead, SealKdf, SealKem>(
        &OpModeS::Base,
        &recipient(to)?,
        info,
        plaintext,
        aad,
    )
    .map_err(|_| D1Error::InvalidKey("device seal public key rejected by HPKE".into()))?;
    Ok((enc.to_bytes().into(), ct))
}

/// `hpke_seal` with a caller-supplied RNG, so a test can pin the RFC 9180 known-answer vector.
#[cfg(test)]
pub(crate) fn hpke_seal_with_rng(
    rng: &mut impl hpke::rand_core::CryptoRng,
    to: &DeviceSealPublic,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> D1Result<([u8; 32], Vec<u8>)> {
    let (enc, ct) = hpke::single_shot_seal_with_rng::<SealAead, SealKdf, SealKem>(
        &OpModeS::Base,
        &recipient(to)?,
        info,
        plaintext,
        aad,
        rng,
    )
    .map_err(|_| D1Error::InvalidKey("device seal public key rejected by HPKE".into()))?;
    Ok((enc.to_bytes().into(), ct))
}

/// HPKE-open `ciphertext` with `sk`. Any failure (wrong key, wrong `info` or `aad`, tampering, low-order `enc`) is
/// [`D1Error::AeadAuthFailed`]; the cause is deliberately not distinguished.
pub(crate) fn hpke_open(
    sk: &DeviceSealKey,
    enc: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> D1Result<Zeroizing<Vec<u8>>> {
    let enc =
        <SealKem as KemTrait>::EncappedKey::from_bytes(enc).map_err(|_| D1Error::AeadAuthFailed)?;
    let pt = hpke::single_shot_open::<SealAead, SealKdf, SealKem>(
        &OpModeR::Base,
        &sk.0,
        &enc,
        info,
        ciphertext,
        aad,
    )
    .map_err(|_| D1Error::AeadAuthFailed)?;
    Ok(Zeroizing::new(pt))
}

fn recipient(to: &DeviceSealPublic) -> D1Result<<SealKem as KemTrait>::PublicKey> {
    <<SealKem as KemTrait>::PublicKey as Deserializable>::from_bytes(&to.0)
        .map_err(|_| D1Error::InvalidKey("device seal public key".into()))
}

/// A test RNG that pins the ephemeral key of one HPKE seal.
#[cfg(test)]
pub(crate) mod test_rng {
    use hpke::rand_core::{TryCryptoRng, TryRng};

    /// An RNG that hands out exactly the bytes it was given, then panics: it pins the ephemeral key of one seal.
    pub(crate) struct FixedRng<'a>(pub(crate) &'a [u8]);

    impl TryRng for FixedRng<'_> {
        type Error = std::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            unreachable!("HPKE X25519 encap draws only a 32-byte seed")
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            unreachable!("HPKE X25519 encap draws only a 32-byte seed")
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
            assert!(dest.len() <= self.0.len(), "RNG asked for too many bytes");
            let (head, rest) = self.0.split_at(dest.len());
            dest.copy_from_slice(head);
            self.0 = rest;
            Ok(())
        }
    }
    impl TryCryptoRng for FixedRng<'_> {}
}

#[cfg(test)]
mod tests {
    use super::test_rng::FixedRng;
    use super::*;

    fn h32(s: &str) -> [u8; 32] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    // RFC 9180 appendix A.2.1: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305, mode_base, sequence 0.
    const INFO: &str = "4f6465206f6e2061204772656369616e2055726e";
    const IKM_E: &str = "909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b";
    const PK_EM: &str = "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a";
    const PK_RM: &str = "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a";
    const SK_RM: &str = "8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb";
    const PT: &str = "4265617574792069732074727574682c20747275746820626561757479";
    const AAD: &str = "436f756e742d30";
    const CT: &str = "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28";

    #[test]
    fn rfc9180_a2_1_seal_reproduces_the_published_enc_and_ciphertext() {
        let to = DeviceSealPublic::from_bytes(h32(PK_RM));
        let ikm = hex::decode(IKM_E).unwrap();
        let (enc, ct) = hpke_seal_with_rng(
            &mut FixedRng(&ikm),
            &to,
            &hex::decode(INFO).unwrap(),
            &hex::decode(AAD).unwrap(),
            &hex::decode(PT).unwrap(),
        )
        .unwrap();
        assert_eq!(hex::encode(enc), PK_EM);
        assert_eq!(hex::encode(ct), CT);
    }

    #[test]
    fn rfc9180_a2_1_open_decrypts_the_published_ciphertext() {
        let sk = DeviceSealKey::from_bytes(h32(SK_RM));
        assert_eq!(sk.public().as_bytes(), &h32(PK_RM));
        let pt = hpke_open(
            &sk,
            &h32(PK_EM),
            &hex::decode(INFO).unwrap(),
            &hex::decode(AAD).unwrap(),
            &hex::decode(CT).unwrap(),
        )
        .unwrap();
        assert_eq!(hex::encode(&*pt), PT);
    }

    #[test]
    fn seal_open_roundtrip_binds_key_info_aad_and_bytes() {
        let sk = DeviceSealKey::generate().unwrap();
        let (enc, ct) = hpke_seal(&sk.public(), b"info", b"aad", b"secret").unwrap();
        assert_eq!(ct.len(), b"secret".len() + 16);
        assert_eq!(
            &*hpke_open(&sk, &enc, b"info", b"aad", &ct).unwrap(),
            b"secret"
        );

        let other = DeviceSealKey::generate().unwrap();
        for bad in [
            hpke_open(&other, &enc, b"info", b"aad", &ct),
            hpke_open(&sk, &enc, b"INFO", b"aad", &ct),
            hpke_open(&sk, &enc, b"info", b"AAD", &ct),
        ] {
            assert_eq!(bad.unwrap_err(), D1Error::AeadAuthFailed);
        }
        let mut t = ct.clone();
        t[0] ^= 1;
        assert!(hpke_open(&sk, &enc, b"info", b"aad", &t).is_err());
        let mut e = enc;
        e[0] ^= 1;
        assert!(hpke_open(&sk, &e, b"info", b"aad", &ct).is_err());
    }

    #[test]
    fn low_order_points_are_rejected_on_both_sides() {
        // u = 0, u = 1 and the two well-known order-8 points: every DH with them is all zeros (RFC 9180 7.1.4).
        let points = [
            [0u8; 32],
            {
                let mut p = [0u8; 32];
                p[0] = 1;
                p
            },
            h32("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
            h32("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
        ];
        let sk = DeviceSealKey::generate().unwrap();
        let (good_enc, ct) = hpke_seal(&sk.public(), b"i", b"a", b"k").unwrap();
        for p in points {
            assert!(
                hpke_seal(&DeviceSealPublic::from_bytes(p), b"i", b"a", b"k").is_err(),
                "sealing to low-order point {} must fail",
                hex::encode(p)
            );
            assert!(
                hpke_open(&sk, &p, b"i", b"a", &ct).is_err(),
                "opening with low-order enc {} must fail",
                hex::encode(p)
            );
        }
        assert!(hpke_open(&sk, &good_enc, b"i", b"a", &ct).is_ok());
    }

    #[test]
    fn seal_key_roundtrips_and_never_prints() {
        let sk = DeviceSealKey::generate().unwrap();
        let again = DeviceSealKey::from_bytes(*sk.to_bytes());
        assert_eq!(sk.public(), again.public());
        assert_eq!(format!("{sk:?}"), "DeviceSealKey([redacted])");
        assert_ne!(
            sk.public(),
            DeviceSealKey::generate().unwrap().public(),
            "two fresh keys differ"
        );
    }

    #[test]
    fn validate_refuses_exactly_the_keys_hpke_cannot_seal_to() {
        assert!(DeviceSealKey::generate()
            .unwrap()
            .public()
            .validate()
            .is_ok());
        assert!(DeviceSealPublic::from_bytes(h32(PK_RM)).validate().is_ok());
        let mut one = [0u8; 32];
        one[0] = 1;
        for bad in [[0u8; 32], one] {
            assert!(matches!(
                DeviceSealPublic::from_bytes(bad).validate(),
                Err(D1Error::InvalidKey(_))
            ));
        }
    }
}
