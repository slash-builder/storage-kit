//! Enrolment: the steward takes a seal key only if the device's identity key attests it, and only a usable key.

mod common;

use common::{signer, Steward, LEDGER};
use std::collections::BTreeMap;
use storage_kit::d1::*;

fn fresh() -> DeviceSealPublic {
    DeviceSealKey::generate().unwrap().public()
}

/// A challenge no steward ever issued.
fn never_issued() -> EnrolChallenge {
    [0xEE; ENROL_CHALLENGE_LEN]
}

fn realm_id(steward: &Steward) -> [u8; 32] {
    steward.realm_id
}

/// What the steward ends up holding for `device`: whether it is enrolled, and which seal key a grant would use.
fn can_open(
    steward: &Steward,
    st: &PartitionState,
    device: &str,
    key: &DeviceSealKey,
) -> Option<bool> {
    if !st.is_enrolled(device) {
        return None;
    }
    let g = st
        .grant_epoch(&steward.realm, &steward.key, LEDGER, device, 1)
        .unwrap();
    Some(g.open(&steward.certs(), key).unwrap().is_some())
}

#[test]
fn an_attested_key_is_enrolled_and_receives_grants() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let key = DeviceSealKey::generate().unwrap();
    steward.enrol(&mut st, "device-a", key.public()).unwrap();
    assert!(st.is_enrolled("device-a"));
    assert_eq!(can_open(&steward, &st, "device-a", &key), Some(true));
}

#[test]
fn an_unattested_or_wrongly_attested_key_is_refused_and_nothing_is_enrolled() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let key = DeviceSealKey::generate().unwrap();
    let public = key.public();
    // The realm knows device_a and device_b, and the steward has asked each of them to enrol.
    let (cv, ce) = (
        steward.challenge(&mut st, "device-a").unwrap(),
        steward.challenge(&mut st, "device-b").unwrap(),
    );
    let roster = steward.roster();
    let good = steward.attest(st.tag(), "device-a", cv, &public).unwrap();
    let enrol = |st: &mut PartitionState,
                 id: &str,
                 challenge: EnrolChallenge,
                 public: DeviceSealPublic,
                 a: &SealKeyAttestation| {
        st.enroll(&steward.key, &roster, id, &challenge, public, a)
    };

    // A flipped bit anywhere in the attestation.
    let bytes = good.to_bytes();
    for i in 0..bytes.len() {
        let mut t = bytes;
        t[i] ^= 1;
        let t = SealKeyAttestation::from_bytes(&t).unwrap();
        assert!(
            enrol(&mut st, "device-a", cv, public, &t).is_err(),
            "byte {i}"
        );
        assert!(!st.is_enrolled("device-a"));
    }
    // A signature by another device of the same realm, presented as device_a's: the roster lists device_a's own key.
    let by_device_b = steward.attest(st.tag(), "device-b", ce, &public).unwrap();
    assert!(matches!(
        enrol(&mut st, "device-a", cv, public, &by_device_b),
        Err(D1Error::InvalidKey(m)) if m.contains("does not list")
    ));
    // The same attestation is no use for another device id, or a device the realm does not know.
    assert!(enrol(&mut st, "device-b", ce, public, &good).is_err());
    assert!(enrol(&mut st, "stranger", cv, public, &good).is_err());
    // A key the device never attested, and one attested for another realm.
    assert_eq!(
        enrol(&mut st, "device-a", cv, fresh(), &good).unwrap_err(),
        D1Error::BadSignature
    );
    let other_realm = SealKeyAttestation::sign(
        &steward.identity_of("device-a"),
        &[7; 32],
        st.tag(),
        "device-a",
        &cv,
        &public,
    )
    .unwrap();
    assert_eq!(
        enrol(&mut st, "device-a", cv, public, &other_realm).unwrap_err(),
        D1Error::BadSignature
    );
    // An identity the roster does not list at all (made up by whoever is asking), signed correctly.
    let made_up = SealKeyAttestation::sign(
        &signer(),
        &realm_id(&steward),
        st.tag(),
        "device-a",
        &cv,
        &public,
    )
    .unwrap();
    assert!(enrol(&mut st, "device-a", cv, public, &made_up).is_err());
    assert!(!st.is_enrolled("device-a"));

    // Control: the genuine attestation is accepted by the very same call, and none of the refusals used up the challenge.
    enrol(&mut st, "device-a", cv, public, &good).unwrap();
    assert_eq!(can_open(&steward, &st, "device-a", &key), Some(true));
}

#[test]
fn the_roster_is_consulted_at_enrolment_and_a_replacement_needs_an_attestation_too() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let old = DeviceSealKey::generate().unwrap();
    steward.enrol(&mut st, "device-a", old.public()).unwrap();

    // The realm drops the device from its roster: no enrolment, and no replacement.
    let mut roster: BTreeMap<String, [u8; 32]> = steward.roster();
    let new = DeviceSealKey::generate().unwrap();
    let challenge = steward.challenge(&mut st, "device-a").unwrap();
    let attestation = steward
        .attest(st.tag(), "device-a", challenge, &new.public())
        .unwrap();
    roster.remove("device-a");
    assert!(st
        .re_enroll(
            &steward.key,
            &roster,
            "device-a",
            &challenge,
            new.public(),
            &attestation
        )
        .is_err());
    // The old key is still the one grants are sealed to.
    assert_eq!(can_open(&steward, &st, "device-a", &old), Some(true));
    assert_eq!(can_open(&steward, &st, "device-a", &new), Some(false));

    // A replacement key nobody attested is refused; an attested one replaces it.
    let unattested = DeviceSealKey::generate().unwrap();
    let by_hand = SealKeyAttestation {
        identity_pub: attestation.identity_pub,
        signature: [0u8; 64],
    };
    assert!(st
        .re_enroll(
            &steward.key,
            &steward.roster(),
            "device-a",
            &challenge,
            unattested.public(),
            &by_hand
        )
        .is_err());
    assert_eq!(can_open(&steward, &st, "device-a", &old), Some(true));
    st.re_enroll(
        &steward.key,
        &steward.roster(),
        "device-a",
        &challenge,
        new.public(),
        &attestation,
    )
    .unwrap();
    assert_eq!(can_open(&steward, &st, "device-a", &new), Some(true));
    assert_eq!(can_open(&steward, &st, "device-a", &old), Some(false));
}

#[test]
fn a_device_id_the_steward_cannot_hold_is_refused() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    for id in ["".to_string(), "d".repeat(65)] {
        assert!(steward.enrol(&mut st, &id, fresh()).is_err(), "{id:?}");
        assert!(!st.is_enrolled(&id));
    }
    assert!(steward.enrol(&mut st, &"d".repeat(64), fresh()).is_ok());
}

/// `p = 2^255 - 19` plus `k` (for `k <= 18`, so no carry leaves the first byte), as 32 little-endian bytes.
fn p_plus(k: u8) -> [u8; 32] {
    assert!(k <= 18);
    let mut v = [0xffu8; 32];
    v[31] = 0x7f;
    v[0] = 0xed + k;
    v
}

#[test]
fn small_order_and_non_canonical_seal_keys_are_never_enrolled() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let mut cases: Vec<(String, [u8; 32])> = Vec::new();
    let named = [
        ("zero", [0u8; 32]),
        ("one", {
            let mut b = [0u8; 32];
            b[0] = 1;
            b
        }),
        (
            "order 8 (a)",
            hex::decode("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
                .unwrap()
                .try_into()
                .unwrap(),
        ),
        (
            "order 8 (b)",
            hex::decode("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157")
                .unwrap()
                .try_into()
                .unwrap(),
        ),
        ("p - 1", {
            let mut b = p_plus(0);
            b[0] -= 1;
            b
        }),
    ];
    for (n, k) in named {
        cases.push((n.to_string(), k));
    }
    // Encodings that are not the one canonical form: u >= p, and the top bit set.
    for k in 0..=18u8 {
        cases.push((format!("p + {k}"), p_plus(k)));
    }
    let mut top = [0u8; 32];
    top[31] = 0x80;
    cases.push(("2^255".into(), top));
    let good = DeviceSealKey::generate().unwrap().public();
    let mut with_top = *good.as_bytes();
    with_top[31] |= 0x80;
    cases.push(("a good key with the top bit set".into(), with_top));
    for (name, k) in cases {
        let public = DeviceSealPublic::from_bytes(k);
        assert!(
            matches!(public.validate(), Err(D1Error::InvalidKey(_))),
            "{name}: {}",
            hex::encode(k)
        );
        let challenge = steward.challenge(&mut st, "device-a").unwrap();
        let forced = steward.attest_unchecked(st.tag(), "device-a", challenge, &public);
        assert!(
            st.enroll(
                &steward.key,
                &steward.roster(),
                "device-a",
                &challenge,
                public,
                &forced
            )
            .is_err(),
            "{name}"
        );
        assert!(!st.is_enrolled("device-a"), "{name}");
    }
    // And ordinary keys, in their one canonical form, are all fine.
    for _ in 0..200 {
        let k = DeviceSealKey::generate().unwrap().public();
        assert!(k.validate().is_ok());
        assert_eq!(k.as_bytes()[31] & 0x80, 0);
    }
    assert!(good.validate().is_ok());
}

#[test]
fn a_device_pins_the_realm_root_and_has_no_way_to_change_it() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let key = DeviceSealKey::generate().unwrap();
    steward.enrol(&mut st, "device-a", key.public()).unwrap();
    let mut ring = steward.keyring(key);
    assert_eq!(ring.realm_root(), &steward.vk());
    // A steward certified by another root, who also holds a valid attestation for this device, is not believed.
    let other = Steward::new();
    let mut theirs = other.private("person-a");
    other.enrol(&mut theirs, "device-a", ring.public()).unwrap();
    let g = theirs
        .grant_epoch(&other.realm, &other.key, LEDGER, "device-a", 1)
        .unwrap();
    assert!(ring.accept(&g).is_err());
    assert_eq!(ring.realm_root(), &steward.vk());
    assert!(!ring.holds(&theirs.id(), 1));
    let _ = ring.accept(
        &st.grant_epoch(&steward.realm, &steward.key, LEDGER, "device-a", 1)
            .unwrap(),
    );
    assert!(ring.holds(&st.id(), 1));
}

// ---------------------------------------------------------------------------------------------------------------
// Freshness: an attestation names its device and answers one challenge the steward issued.

#[test]
fn an_attestation_is_good_once_and_a_replay_is_refused() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let key = DeviceSealKey::generate().unwrap();
    let challenge = steward.challenge(&mut st, "device-a").unwrap();
    let att = steward
        .attest(st.tag(), "device-a", challenge, &key.public())
        .unwrap();
    let roster = steward.roster();
    st.enroll(
        &steward.key,
        &roster,
        "device-a",
        &challenge,
        key.public(),
        &att,
    )
    .unwrap();
    // While the device is enrolled, a second enrolment of its id is refused outright.
    assert_eq!(
        st.enroll(
            &steward.key,
            &roster,
            "device-a",
            &challenge,
            key.public(),
            &att
        )
        .unwrap_err(),
        D1Error::AlreadyEnrolled("device-a".into())
    );
    // Once the device is gone from the roster, the used challenge still does not enrol it again.
    st.revoke_device(&steward.realm, &steward.key, LEDGER, "device-a")
        .unwrap();
    for _ in 0..2 {
        assert_eq!(
            st.enroll(
                &steward.key,
                &roster,
                "device-a",
                &challenge,
                key.public(),
                &att
            )
            .unwrap_err(),
            D1Error::StaleEnrolmentChallenge
        );
    }
    assert!(!st.is_enrolled("device-a"));
}

#[test]
fn an_attestation_kept_from_an_earlier_enrolment_cannot_put_the_old_key_back() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let (a, b) = (
        DeviceSealKey::generate().unwrap(),
        DeviceSealKey::generate().unwrap(),
    );
    // The device enrols key A, then re-enrols under key B.
    let c1 = steward.challenge(&mut st, "device-a").unwrap();
    let att_a = steward
        .attest(st.tag(), "device-a", c1, &a.public())
        .unwrap();
    st.enroll(
        &steward.key,
        &steward.roster(),
        "device-a",
        &c1,
        a.public(),
        &att_a,
    )
    .unwrap();
    let c2 = steward.challenge(&mut st, "device-a").unwrap();
    assert_ne!(c2, c1, "a new challenge is a new random value");
    let att_b = steward
        .attest(st.tag(), "device-a", c2, &b.public())
        .unwrap();
    st.re_enroll(
        &steward.key,
        &steward.roster(),
        "device-a",
        &c2,
        b.public(),
        &att_b,
    )
    .unwrap();
    assert_eq!(can_open(&steward, &st, "device-a", &b), Some(true));

    // Presenting A's old attestation again, under any challenge, changes nothing.
    for challenge in [c1, c2, never_issued()] {
        assert!(st
            .re_enroll(
                &steward.key,
                &steward.roster(),
                "device-a",
                &challenge,
                a.public(),
                &att_a
            )
            .is_err());
    }
    assert_eq!(can_open(&steward, &st, "device-a", &b), Some(true));
    assert_eq!(can_open(&steward, &st, "device-a", &a), Some(false));
}

#[test]
fn a_newer_challenge_retires_an_older_one_that_was_never_used() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let (a, b) = (
        DeviceSealKey::generate().unwrap(),
        DeviceSealKey::generate().unwrap(),
    );
    let c1 = steward.challenge(&mut st, "device-a").unwrap();
    let att_a = steward
        .attest(st.tag(), "device-a", c1, &a.public())
        .unwrap();
    let c2 = steward.challenge(&mut st, "device-a").unwrap();
    let att_b = steward
        .attest(st.tag(), "device-a", c2, &b.public())
        .unwrap();
    // A challenge that was never issued is no better.
    let att_future = steward
        .attest(st.tag(), "device-a", never_issued(), &a.public())
        .unwrap();
    let roster = steward.roster();
    for (challenge, public, att) in [
        (c1, a.public(), &att_a),
        (never_issued(), a.public(), &att_future),
        ([0u8; ENROL_CHALLENGE_LEN], a.public(), &att_a),
    ] {
        assert_eq!(
            st.enroll(&steward.key, &roster, "device-a", &challenge, public, att)
                .unwrap_err(),
            D1Error::StaleEnrolmentChallenge
        );
    }
    assert!(!st.is_enrolled("device-a"));
    st.enroll(&steward.key, &roster, "device-a", &c2, b.public(), &att_b)
        .unwrap();
    assert_eq!(can_open(&steward, &st, "device-a", &b), Some(true));
}

#[test]
fn a_challenge_that_differs_from_the_outstanding_one_in_any_single_bit_is_refused() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let key = DeviceSealKey::generate().unwrap();
    let outstanding = steward.challenge(&mut st, "device-a").unwrap();
    for bit in 0..ENROL_CHALLENGE_LEN * 8 {
        let mut near = outstanding;
        near[bit / 8] ^= 1 << (bit % 8);
        // Even an attestation that is right about everything but the challenge, made for the near miss itself.
        let att = steward
            .attest(st.tag(), "device-a", near, &key.public())
            .unwrap();
        assert_eq!(
            st.enroll(
                &steward.key,
                &steward.roster(),
                "device-a",
                &near,
                key.public(),
                &att
            )
            .unwrap_err(),
            D1Error::StaleEnrolmentChallenge,
            "bit {bit}"
        );
    }
    assert!(!st.is_enrolled("device-a"));
    // The outstanding one still works: no refusal used it up.
    let att = steward
        .attest(st.tag(), "device-a", outstanding, &key.public())
        .unwrap();
    st.enroll(
        &steward.key,
        &steward.roster(),
        "device-a",
        &outstanding,
        key.public(),
        &att,
    )
    .unwrap();
    // It is spent now: the same answer, offered for a re-enrolment, is not the outstanding challenge any more.
    assert_eq!(
        st.re_enroll(
            &steward.key,
            &steward.roster(),
            "device-a",
            &outstanding,
            fresh(),
            &att
        )
        .unwrap_err(),
        D1Error::StaleEnrolmentChallenge
    );
}

#[test]
fn an_attestation_names_its_device_even_when_one_identity_is_listed_under_two_ids() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let identity = steward.identity_of("device-a").verifying_key().to_bytes();
    let roster: BTreeMap<String, [u8; 32]> = [
        ("device-a".to_string(), identity),
        ("device-b".into(), identity),
    ]
    .into_iter()
    .collect();
    let key = DeviceSealKey::generate().unwrap();
    let cv = st.issue_enrol_challenge(&roster, "device-a").unwrap();
    let ce = st.issue_enrol_challenge(&roster, "device-b").unwrap();
    assert_ne!(cv, ce);
    let att_device_a = steward
        .attest(st.tag(), "device-a", cv, &key.public())
        .unwrap();
    // Same identity, same challenge number, same key: only the device id differs.
    assert_eq!(
        st.enroll(
            &steward.key,
            &roster,
            "device-b",
            &ce,
            key.public(),
            &att_device_a
        )
        .unwrap_err(),
        D1Error::BadSignature
    );
    assert!(!st.is_enrolled("device-b"));
    st.enroll(
        &steward.key,
        &roster,
        "device-a",
        &cv,
        key.public(),
        &att_device_a,
    )
    .unwrap();
}

#[test]
fn only_a_device_the_realm_lists_is_issued_a_challenge_and_each_one_is_new() {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    assert_eq!(
        st.issue_enrol_challenge(&steward.roster(), "stranger")
            .unwrap_err(),
        D1Error::KeyMissing("stranger".into())
    );
    assert!(steward.challenge(&mut st, "").is_err());
    assert!(steward.challenge(&mut st, &"d".repeat(65)).is_err());
    let issued: std::collections::BTreeSet<EnrolChallenge> = (0..4)
        .map(|_| steward.challenge(&mut st, "device-a").unwrap())
        .collect();
    assert_eq!(issued.len(), 4, "128 random bits do not repeat");
    // Another device has its own.
    assert!(!issued.contains(&steward.challenge(&mut st, "device-b").unwrap()));

    // A device that was enrolled and then revoked is issued a new challenge, and an attestation from before cannot be
    // reused.
    let mut st = steward.private("person-a");
    let key = DeviceSealKey::generate().unwrap();
    let c1 = steward.challenge(&mut st, "device-a").unwrap();
    let att = steward
        .attest(st.tag(), "device-a", c1, &key.public())
        .unwrap();
    st.enroll(
        &steward.key,
        &steward.roster(),
        "device-a",
        &c1,
        key.public(),
        &att,
    )
    .unwrap();
    st.revoke_device(&steward.realm, &steward.key, LEDGER, "device-a")
        .unwrap();
    assert!(!st.is_enrolled("device-a"));
    assert_ne!(steward.challenge(&mut st, "device-a").unwrap(), c1);
    assert!(st
        .enroll(
            &steward.key,
            &steward.roster(),
            "device-a",
            &c1,
            key.public(),
            &att
        )
        .is_err());
    assert!(!st.is_enrolled("device-a"));
}

/// Two partitions of one realm, each with its own enrolment state.
fn two_partitions(steward: &Steward) -> (PartitionState, PartitionState) {
    (
        steward.state_of(PartitionKind::household_shared("kitchen").unwrap()),
        steward.state_of(PartitionKind::household_shared("garage").unwrap()),
    )
}

#[test]
fn an_attestation_made_for_one_partition_is_refused_in_another_even_when_it_answers_that_partitions_challenge(
) {
    let steward = Steward::new();
    let (mut kitchen, mut garage) = two_partitions(&steward);
    assert_ne!(kitchen.tag(), garage.tag());
    let (old, new) = (fresh(), fresh());

    // The device enrols in the kitchen under `old`, then is wiped and re-enrols there under `new`: `old` is retired in the
    // kitchen.
    let c = steward.challenge(&mut kitchen, "device-a").unwrap();
    let att_old = steward.attest(kitchen.tag(), "device-a", c, &old).unwrap();
    kitchen
        .enroll(
            &steward.key,
            &steward.roster(),
            "device-a",
            &c,
            old,
            &att_old,
        )
        .unwrap();
    steward.re_enrol(&mut kitchen, "device-a", new).unwrap();
    assert_eq!(
        kitchen
            .enroll(
                &steward.key,
                &steward.roster(),
                "device-a",
                &c,
                old,
                &att_old
            )
            .unwrap_err(),
        D1Error::AlreadyEnrolled("device-a".into())
    );

    // The garage now asks device_a to enrol, with a challenge of its own. The old answer, made for the kitchen's challenge, is
    // not the garage's outstanding one. An answer to the garage's own challenge that names the kitchen's tag is refused
    // by the signature, whatever else it is right about (the key, the device, the challenge), and neither refusal uses up the
    // challenge.
    let cg = steward.challenge(&mut garage, "device-a").unwrap();
    assert_ne!(cg, c, "each partition issues challenges of its own");
    assert_eq!(
        garage
            .enroll(
                &steward.key,
                &steward.roster(),
                "device-a",
                &c,
                old,
                &att_old
            )
            .unwrap_err(),
        D1Error::StaleEnrolmentChallenge
    );
    let kitchens_tag_garages_challenge =
        steward.attest(kitchen.tag(), "device-a", cg, &old).unwrap();
    assert_eq!(
        garage
            .enroll(
                &steward.key,
                &steward.roster(),
                "device-a",
                &cg,
                old,
                &kitchens_tag_garages_challenge
            )
            .unwrap_err(),
        D1Error::BadSignature
    );
    assert!(!garage.is_enrolled("device-a"));

    // The honest answer, made for the garage, is taken.
    let honest = steward.attest(garage.tag(), "device-a", cg, &new).unwrap();
    garage
        .enroll(
            &steward.key,
            &steward.roster(),
            "device-a",
            &cg,
            new,
            &honest,
        )
        .unwrap();
    assert!(garage.is_enrolled("device-a"));
    // And an answer made for the garage is no use in the kitchen.
    let mut kitchen2 = steward.state_of(PartitionKind::household_shared("kitchen").unwrap());
    let ck = steward.challenge(&mut kitchen2, "device-a").unwrap();
    let garages_tag_kitchens_challenge =
        steward.attest(garage.tag(), "device-a", ck, &new).unwrap();
    assert_eq!(
        kitchen2
            .enroll(
                &steward.key,
                &steward.roster(),
                "device-a",
                &ck,
                new,
                &garages_tag_kitchens_challenge
            )
            .unwrap_err(),
        D1Error::BadSignature
    );
    assert_eq!(
        kitchen2
            .enroll(
                &steward.key,
                &steward.roster(),
                "device-a",
                &ck,
                new,
                &honest
            )
            .unwrap_err(),
        D1Error::BadSignature
    );
}

#[test]
fn challenges_and_retired_keys_stay_per_partition_and_a_retired_key_stays_retired_where_it_was_retired(
) {
    let steward = Steward::new();
    let (mut kitchen, mut garage) = two_partitions(&steward);
    let (s0, s1, s2) = (fresh(), fresh(), fresh());
    steward.enrol(&mut kitchen, "device-a", s0).unwrap();
    steward.enrol(&mut garage, "device-a", s0).unwrap();
    // The kitchen moves device_a to s1 and then to s2: s0 and s1 are retired there. Nothing was done in the garage.
    steward.re_enrol(&mut kitchen, "device-a", s1).unwrap();
    steward.re_enrol(&mut kitchen, "device-a", s2).unwrap();
    let k1 = steward.challenge(&mut kitchen, "device-a").unwrap();
    let g1 = steward.challenge(&mut garage, "device-a").unwrap();
    assert_ne!(k1, g1);

    // In the garage a retired-in-the-kitchen key is not retired: a re-enrolment to it, answered for the garage, is taken.
    // One answered for the kitchen is refused by the signature, and the refusal leaves the garage as it was.
    let for_kitchen = steward.attest(kitchen.tag(), "device-a", g1, &s1).unwrap();
    assert_eq!(
        garage
            .re_enroll(
                &steward.key,
                &steward.roster(),
                "device-a",
                &g1,
                s1,
                &for_kitchen
            )
            .unwrap_err(),
        D1Error::BadSignature
    );
    let for_garage = steward.attest(garage.tag(), "device-a", g1, &s1).unwrap();
    garage
        .re_enroll(
            &steward.key,
            &steward.roster(),
            "device-a",
            &g1,
            s1,
            &for_garage,
        )
        .unwrap();
    // Re-enrolling the garage entry away from s1 retires s1 there, and a second return to it is refused as retired, with a
    // fresh and correct garage attestation.
    steward.re_enrol(&mut garage, "device-a", s2).unwrap();
    let g2 = steward.challenge(&mut garage, "device-a").unwrap();
    let again = steward.attest(garage.tag(), "device-a", g2, &s1).unwrap();
    assert_eq!(
        garage
            .re_enroll(&steward.key, &steward.roster(), "device-a", &g2, s1, &again)
            .unwrap_err(),
        D1Error::SealKeyRetired
    );
    // The kitchen's own retirement of s1 is as firm.
    let attest_k = steward.attest(kitchen.tag(), "device-a", k1, &s1).unwrap();
    assert_eq!(
        kitchen
            .re_enroll(
                &steward.key,
                &steward.roster(),
                "device-a",
                &k1,
                s1,
                &attest_k
            )
            .unwrap_err(),
        D1Error::SealKeyRetired
    );
}
