//! A consumer builds a realm root, a steward and a device identity with the re-exported Ed25519 types alone.

use storage_kit::d1::ed25519::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use storage_kit::d1::*;

#[test]
fn a_realm_a_steward_and_a_device_identity_are_built_from_the_re_exported_types() {
    let root = SigningKey::from_bytes(&[0x11; 32]);
    let realm_id = [0x80; 32];
    let pinned = RealmRoot::new(&root.verifying_key(), realm_id).unwrap();
    let steward_key = SigningKey::from_bytes(&[0x22; 32]);
    let seal = DeviceSealKey::generate().unwrap().public();
    let cert =
        StewardCert::issue(&root, &realm_id, 1, &steward_key.verifying_key(), &seal).unwrap();
    let steward = StewardSigner::new(steward_key, cert).unwrap();
    let mut certs = CertStore::new(pinned);
    certs.add_certificate(steward.cert()).unwrap();
    assert_eq!(certs.certificates().count(), 1);
    // A device's identity key signs and verifies with the re-exported traits.
    let identity = SigningKey::from_bytes(&[0x44; 32]);
    let public: VerifyingKey = identity.verifying_key();
    let signature: Signature = identity.sign(b"message");
    public.verify(b"message", &signature).unwrap();
    assert!(public.verify(b"another", &signature).is_err());
}

#[test]
fn the_re_exported_types_are_the_ones_this_crate_was_built_against() {
    // The same types as the dependency's own: a value of one is a value of the other.
    let key: ed25519_dalek::SigningKey = SigningKey::from_bytes(&[1; 32]);
    let back: SigningKey = key;
    let public: ed25519_dalek::VerifyingKey = back.verifying_key();
    let _: VerifyingKey = public;
}
