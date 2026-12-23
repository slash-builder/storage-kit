//! Re-enrolment is a new roster entry: a new seal key, a new device root, writer generation 0, and nothing made for the
//! old entry fits the new one.

mod common;

use common::{Steward, LEDGER};
use storage_kit::d1::*;

/// A device as the tests need it: its secrets, and the steward's partition it is enrolled in.
struct Device {
    secrets: DeviceSecrets,
}

impl Device {
    fn new() -> Self {
        Self {
            secrets: DeviceSecrets::generate().unwrap(),
        }
    }

    fn registration(
        &self,
        steward: &Steward,
        id: &str,
        st: &PartitionState,
        gen: u32,
    ) -> WriterKeyRegistration {
        let realm_id = steward.vk().realm_id();
        let writer = derive_writer_key(self.secrets.device_root(), &realm_id, st.tag(), gen);
        WriterKeyRegistration::create(
            &steward.identity_of(id),
            &writer,
            &realm_id,
            st.tag(),
            gen,
            &self.secrets.seal_key().public(),
        )
        .unwrap()
    }
}

fn check(
    steward: &Steward,
    st: &PartitionState,
    id: &str,
    reg: &WriterKeyRegistration,
) -> D1Result<ed25519_dalek::VerifyingKey> {
    st.verify_registration(&steward.key, &steward.roster(), id, reg)
}

#[test]
fn enrolling_an_id_that_is_enrolled_is_refused_and_changes_nothing() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let first = DeviceSealKey::generate().unwrap();
    steward.enrol(&mut st, "device-a", first.public()).unwrap();
    steward.bump(&mut st, "device-a").unwrap();
    let challenge = steward.challenge(&mut st, "device-a").unwrap();
    let second = DeviceSealKey::generate().unwrap();
    let att = steward
        .attest(st.tag(), "device-a", challenge, &second.public())
        .unwrap();
    assert_eq!(
        st.enroll(
            &steward.key,
            &steward.roster(),
            "device-a",
            &challenge,
            second.public(),
            &att
        )
        .unwrap_err(),
        D1Error::AlreadyEnrolled("device-a".into())
    );
    assert_eq!(st.writer_gen("device-a"), Some(1));
    let g = st
        .grant_epoch(&steward.realm, &steward.key, LEDGER, "device-a", 1)
        .unwrap();
    assert!(g.open(&steward.certs(), &first).unwrap().is_some());
    assert!(g.open(&steward.certs(), &second).unwrap().is_none());
    // The refusal did not use up the challenge: the sanctioned way in still takes it.
    st.re_enroll(
        &steward.key,
        &steward.roster(),
        "device-a",
        &challenge,
        second.public(),
        &att,
    )
    .unwrap();
}

#[test]
fn re_enrolling_replaces_the_entry_resets_the_generation_and_needs_an_enrolled_device() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let (a, b) = (
        DeviceSealKey::generate().unwrap(),
        DeviceSealKey::generate().unwrap(),
    );
    // A device that is not enrolled has nothing to re-enrol.
    let c = steward.challenge(&mut st, "device-a").unwrap();
    let att = steward
        .attest(st.tag(), "device-a", c, &a.public())
        .unwrap();
    assert_eq!(
        st.re_enroll(
            &steward.key,
            &steward.roster(),
            "device-a",
            &c,
            a.public(),
            &att
        )
        .unwrap_err(),
        D1Error::KeyMissing("device-a".into())
    );
    assert!(!st.is_enrolled("device-a"));

    steward.enrol(&mut st, "device-a", a.public()).unwrap();
    for _ in 0..3 {
        steward.bump(&mut st, "device-a").unwrap();
    }
    assert_eq!(st.writer_gen("device-a"), Some(3));
    steward.re_enrol(&mut st, "device-a", b.public()).unwrap();
    assert_eq!(st.writer_gen("device-a"), Some(0));
    // Grants go to the new key only, and carry generation 0.
    let g = st
        .grant_epoch(&steward.realm, &steward.key, LEDGER, "device-a", 1)
        .unwrap();
    assert!(g.open(&steward.certs(), &b).unwrap().unwrap().gen == 0);
    assert!(g.open(&steward.certs(), &a).unwrap().is_none());
    // Still one entry: the roster did not grow.
    assert!(st.is_enrolled("device-a"));
}

#[test]
fn a_re_enrolment_under_the_same_key_or_a_key_ever_retired_is_refused() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let (a, b, c) = (
        DeviceSealKey::generate().unwrap(),
        DeviceSealKey::generate().unwrap(),
        DeviceSealKey::generate().unwrap(),
    );
    steward.enrol(&mut st, "device-a", a.public()).unwrap();
    // The same key again is not a re-enrolment.
    assert_eq!(
        steward
            .re_enrol(&mut st, "device-a", a.public())
            .unwrap_err(),
        D1Error::SealKeyRetired
    );
    steward.re_enrol(&mut st, "device-a", b.public()).unwrap();
    // Going back to the key it left is refused too, and the current key stays.
    assert_eq!(
        steward
            .re_enrol(&mut st, "device-a", a.public())
            .unwrap_err(),
        D1Error::SealKeyRetired
    );
    steward.re_enrol(&mut st, "device-a", c.public()).unwrap();
    for old in [&a, &b] {
        assert_eq!(
            steward
                .re_enrol(&mut st, "device-a", old.public())
                .unwrap_err(),
            D1Error::SealKeyRetired
        );
    }
    let g = st
        .grant_epoch(&steward.realm, &steward.key, LEDGER, "device-a", 1)
        .unwrap();
    assert!(g.open(&steward.certs(), &c).unwrap().is_some());

    // A device re-added after a revocation is a new entry under a key it never used.
    st.revoke_device(&steward.realm, &steward.key, LEDGER, "device-a")
        .unwrap();
    assert_eq!(
        steward.enrol(&mut st, "device-a", c.public()).unwrap_err(),
        D1Error::SealKeyRetired
    );
    assert!(!st.is_enrolled("device-a"));
    let d = DeviceSealKey::generate().unwrap();
    steward.enrol(&mut st, "device-a", d.public()).unwrap();
    assert_eq!(st.writer_gen("device-a"), Some(0));
}

#[test]
fn a_registration_made_before_re_enrolment_no_longer_fits_the_new_enrolment() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let old = Device::new();
    steward
        .enrol(&mut st, "device-a", old.secrets.seal_key().public())
        .unwrap();
    let before = old.registration(&steward, "device-a", &st, 0);
    let old_writer = check(&steward, &st, "device-a", &before).unwrap();

    // The device is wiped and comes back: a new seal key and a new root, and a new roster entry.
    let new = Device {
        secrets: old.secrets.re_enrolled().unwrap(),
    };
    steward
        .re_enrol(&mut st, "device-a", new.secrets.seal_key().public())
        .unwrap();
    assert_eq!(st.writer_gen("device-a"), Some(0));

    // The old registration names the old seal key, so it no longer verifies against the entry, though its own signatures
    // still hold and the generation matches.
    assert_eq!(before.gen, 0);
    before
        .verify(&steward.vk().realm_id(), &steward.roster()["device-a"])
        .unwrap();
    assert!(matches!(
        check(&steward, &st, "device-a", &before).unwrap_err(),
        D1Error::InvalidKey(m) if m.contains("seal key")
    ));
    // A registration made by the new device at the assigned generation does, and names a different writer key.
    let after = new.registration(&steward, "device-a", &st, 0);
    let new_writer = check(&steward, &st, "device-a", &after).unwrap();
    assert_ne!(new_writer, old_writer);
}

#[test]
fn a_registration_is_checked_against_the_enrolment_it_claims() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let dev = Device::new();
    steward
        .enrol(&mut st, "device-a", dev.secrets.seal_key().public())
        .unwrap();
    steward.bump(&mut st, "device-a").unwrap();
    let good = dev.registration(&steward, "device-a", &st, 1);
    check(&steward, &st, "device-a", &good).unwrap();

    // Another generation than the one assigned (older or newer).
    for gen in [0, 2] {
        let reg = dev.registration(&steward, "device-a", &st, gen);
        assert!(
            matches!(check(&steward, &st, "device-a", &reg).unwrap_err(), D1Error::InvalidKey(m) if m.contains("generation")),
            "{gen}"
        );
    }
    // Another partition.
    let other = steward.private("al");
    let reg = dev.registration(&steward, "device-a", &other, 1);
    assert!(matches!(
        check(&steward, &st, "device-a", &reg).unwrap_err(),
        D1Error::InvalidPartition(_)
    ));
    // Not enrolled here, or signed by another device's identity key.
    assert_eq!(
        check(&steward, &st, "device-b", &good).unwrap_err(),
        D1Error::KeyMissing("device-b".into())
    );
    let other_dev = Device::new();
    steward
        .enrol(&mut st, "device-b", other_dev.secrets.seal_key().public())
        .unwrap();
    assert!(matches!(
        check(&steward, &st, "device-b", &good).unwrap_err(),
        D1Error::InvalidKey(_)
    ));
    // A registration for another realm.
    let mut foreign = good.clone();
    foreign.realm_id = [9; 32];
    assert!(check(&steward, &st, "device-a", &foreign).is_err());
    // A device the realm no longer lists.
    let mut roster = steward.roster();
    roster.remove("device-a");
    assert_eq!(
        st.verify_registration(&steward.key, &roster, "device-a", &good)
            .unwrap_err(),
        D1Error::KeyMissing("device-a".into())
    );
}

#[test]
fn one_challenge_enrols_one_key_even_when_two_were_attested_for_it() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let (a, b, c) = (
        DeviceSealKey::generate().unwrap(),
        DeviceSealKey::generate().unwrap(),
        DeviceSealKey::generate().unwrap(),
    );
    steward.enrol(&mut st, "device-a", a.public()).unwrap();
    let challenge = steward.challenge(&mut st, "device-a").unwrap();
    let for_b = steward
        .attest(st.tag(), "device-a", challenge, &b.public())
        .unwrap();
    let for_c = steward
        .attest(st.tag(), "device-a", challenge, &c.public())
        .unwrap();
    st.re_enroll(
        &steward.key,
        &steward.roster(),
        "device-a",
        &challenge,
        b.public(),
        &for_b,
    )
    .unwrap();
    assert_eq!(
        st.re_enroll(
            &steward.key,
            &steward.roster(),
            "device-a",
            &challenge,
            c.public(),
            &for_c
        )
        .unwrap_err(),
        D1Error::StaleEnrolmentChallenge
    );
    let g = st
        .grant_epoch(&steward.realm, &steward.key, LEDGER, "device-a", 1)
        .unwrap();
    assert!(g.open(&steward.certs(), &b).unwrap().is_some());
}

#[test]
fn a_seal_key_belongs_to_one_device_id() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let (a, b) = (
        DeviceSealKey::generate().unwrap(),
        DeviceSealKey::generate().unwrap(),
    );
    steward.enrol(&mut st, "device-a", a.public()).unwrap();
    // Another device cannot be enrolled under device_a's key, neither as a new entry nor as a re-enrolment, even though its
    // own identity key attests the key.
    steward.identity_of("device-b");
    assert_eq!(
        steward.enrol(&mut st, "device-b", a.public()).unwrap_err(),
        D1Error::SealKeyInUse
    );
    // A different key is fine even if it starts with the same byte (the whole key is compared).
    let near = loop {
        let k = DeviceSealKey::generate().unwrap();
        if k.public().as_bytes()[0] == a.public().as_bytes()[0] && k.public() != a.public() {
            break k;
        }
    };
    steward.enrol(&mut st, "device-b", near.public()).unwrap();
    steward.re_enrol(&mut st, "device-b", b.public()).unwrap();
    assert_eq!(
        steward
            .re_enrol(&mut st, "device-b", a.public())
            .unwrap_err(),
        D1Error::SealKeyInUse
    );
    // Nothing moved: each device's grants open under its own key only.
    for (id, mine, other) in [("device-a", &a, &b), ("device-b", &b, &a)] {
        let g = st
            .grant_epoch(&steward.realm, &steward.key, LEDGER, id, 1)
            .unwrap();
        assert!(g.open(&steward.certs(), mine).unwrap().is_some());
        assert!(g.open(&steward.certs(), other).unwrap().is_none());
    }
    // Once device_a has moved on, its old key is retired (not free): device_b still cannot take it.
    steward
        .re_enrol(
            &mut st,
            "device-a",
            DeviceSealKey::generate().unwrap().public(),
        )
        .unwrap();
    assert_eq!(
        steward
            .re_enrol(&mut st, "device-b", a.public())
            .unwrap_err(),
        D1Error::SealKeyRetired
    );
}
