//! What the steward keeps for restore grants: the generation of a restore grant retires the one before it, the cap on
//! requests is per enrolment, and the ledger of issued generations and answered nonces is stored before a grant is
//! returned, signed by the steward, and loads into a rebuilt state only if it has lost nothing the state holds. The
//! layout's own bounds and order are checked in the unit tests of `d1::partition`.

mod common;

use common::{Steward, LEDGER};
use storage_kit::d1::*;

/// A steward and one partition with the device "device-a" enrolled; the lost unit had been issued `used` more generations.
struct Lab {
    steward: Steward,
    st: PartitionState,
    secrets: DeviceSecrets,
    tag: PartitionTag,
}

fn lab(used: u32) -> Lab {
    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let tag = *st.tag();
    let mut secrets = DeviceSecrets::generate().unwrap();
    steward
        .enrol(&mut st, "device-a", secrets.seal_key().public())
        .unwrap();
    secrets.record_gen_persisted(tag, 0, |_| Ok(())).unwrap();
    for _ in 0..used {
        steward.bump(&mut st, "device-a").unwrap();
    }
    Lab {
        steward,
        st,
        secrets,
        tag,
    }
}

impl Lab {
    /// A request of the device with the nonce `[n; 16]`.
    fn request(&self, n: u8) -> RestoreRequest {
        RestoreRequest::sign(
            &self.steward.identity_of("device-a"),
            &self.steward.realm_id,
            &self.tag,
            "device-a",
            self.secrets.install_marker().as_bytes(),
            &[n; RESTORE_NONCE_LEN],
        )
        .unwrap()
    }

    /// Answer `request`, storing the ledger the way a steward would: the last stored bytes are in `stored`.
    fn grant_storing(
        &mut self,
        request: &RestoreRequest,
        stored: &mut Vec<u8>,
    ) -> D1Result<RestoreGrant> {
        self.st.issue_restore_grant(
            &self.steward.key,
            &self.steward.roster(),
            request,
            LEDGER,
            |bytes| {
                *stored = bytes.to_vec();
                Ok(())
            },
        )
    }

    fn grant(&mut self, request: &RestoreRequest) -> D1Result<RestoreGrant> {
        self.grant_storing(request, &mut Vec::new())
    }

    /// A steward state rebuilt from the roster alone: the same partition, the device enrolled again.
    fn rebuilt(&self) -> PartitionState {
        let mut st = self.steward.private("person-a");
        assert_eq!(st.tag(), &self.tag);
        self.steward
            .enrol(&mut st, "device-a", self.secrets.seal_key().public())
            .unwrap();
        st
    }

    fn writer(&self, gen: u32) -> WriterKey {
        derive_writer_key(
            self.secrets.device_root(),
            &self.steward.realm_id,
            &self.tag,
            gen,
        )
    }
}

#[test]
fn the_generation_a_restore_grant_issues_retires_the_one_before_it() {
    let mut l = lab(2);
    assert_eq!(l.st.retired_below("device-a"), Some(2));
    let old = l.writer(2);
    let request = l.request(1);
    let grant = l.grant(&request).unwrap();
    assert_eq!(l.st.retired_below("device-a"), Some(3));
    let realm_id = l.steward.realm_id;
    let register = |l: &Lab, gen: u32, key: &WriterKey| {
        let reg = WriterKeyRegistration::create(
            &l.steward.identity_of("device-a"),
            key,
            &realm_id,
            &l.tag,
            gen,
            &l.secrets.seal_key().public(),
        )
        .unwrap();
        l.st.verify_registration(&l.steward.key, &l.steward.roster(), "device-a", &reg)
    };
    // The key of the generation that was current is refused; the new generation's key is accepted.
    assert!(register(&l, 2, &old).is_err());
    assert!(register(&l, 3, &l.writer(3)).is_ok());
    let _ = grant;
}

#[test]
fn the_cap_on_requests_is_per_enrolment_and_an_answered_nonce_stays_answered() {
    let mut l = lab(0);
    let identity = l.steward.identity_of("device-a");
    let marker = *l.secrets.install_marker().as_bytes();
    let (realm_id, tag) = (l.steward.realm_id, l.tag);
    let request = |n: u32| {
        let mut nonce = [0u8; RESTORE_NONCE_LEN];
        nonce[..4].copy_from_slice(&n.to_be_bytes());
        RestoreRequest::sign(&identity, &realm_id, &tag, "device-a", &marker, &nonce).unwrap()
    };
    for n in 0..MAX_RESTORE_REQUESTS as u32 {
        l.grant(&request(n)).unwrap();
    }
    let e = l.grant(&request(MAX_RESTORE_REQUESTS as u32)).unwrap_err();
    assert!(matches!(e, D1Error::RestoreRefused(_)), "{e:?}");
    // The device is enrolled again under a new seal key: the cap starts again, and a request that was answered is not
    // answered a second time.
    let again = DeviceSecrets::generate().unwrap();
    l.steward
        .re_enrol(&mut l.st, "device-a", again.seal_key().public())
        .unwrap();
    let e = l.grant(&request(0)).unwrap_err();
    assert!(matches!(e, D1Error::RestoreRefused(_)), "{e:?}");
    let grant = l.grant(&request(MAX_RESTORE_REQUESTS as u32)).unwrap();
    // It opens only with the new seal key, and carries a generation above every one issued before.
    let certs = l.steward.certs();
    assert!(grant.open(&certs, l.secrets.seal_key()).unwrap().is_none());
    let opened = grant.open(&certs, again.seal_key()).unwrap().unwrap();
    assert_eq!(opened.gen, MAX_RESTORE_REQUESTS as u32 + 1);
}

#[test]
fn a_grant_is_returned_only_after_the_ledger_is_stored_and_a_rebuild_never_reuses_a_generation() {
    let mut l = lab(2);
    let mut stored = Vec::new();
    let first = l.request(1);
    let grant = l.grant_storing(&first, &mut stored).unwrap();
    let certs = l.steward.certs();
    let opened = grant.open(&certs, l.secrets.seal_key()).unwrap().unwrap();
    assert_eq!(opened.gen, 3);
    // What was stored when the grant came back already holds it: a steward rebuilt from that file issues a generation above
    // it, and does not answer the same request again.
    let mut again = l.rebuilt();
    again.import_restore_ledger(&stored, &certs).unwrap();
    let e = again
        .issue_restore_grant(&l.steward.key, &l.steward.roster(), &first, LEDGER, |_| {
            Ok(())
        })
        .unwrap_err();
    assert!(matches!(e, D1Error::RestoreRefused(_)), "{e:?}");
    let second = l.request(2);
    let grant = again
        .issue_restore_grant(&l.steward.key, &l.steward.roster(), &second, LEDGER, |_| {
            Ok(())
        })
        .unwrap();
    let opened = grant.open(&certs, l.secrets.seal_key()).unwrap().unwrap();
    assert_eq!(opened.gen, 4);
}

#[test]
fn a_grant_whose_ledger_cannot_be_stored_is_not_returned_and_changes_nothing() {
    let mut l = lab(2);
    let request = l.request(1);
    let before = l.st.export_restore_ledger(&l.steward.key);
    let e =
        l.st.issue_restore_grant(
            &l.steward.key,
            &l.steward.roster(),
            &request,
            LEDGER,
            |_| Err(D1Error::Durable("no space".into())),
        )
        .unwrap_err();
    assert!(matches!(e, D1Error::Durable(_)), "{e:?}");
    // Nothing moved: the generation, the answered nonces and the counts are as they were, and the same request is answered
    // once the ledger can be stored.
    assert_eq!(l.st.writer_gen("device-a"), Some(2));
    assert_eq!(l.st.export_restore_ledger(&l.steward.key), before);
    let grant = l.grant(&request).unwrap();
    let opened = grant
        .open(&l.steward.certs(), l.secrets.seal_key())
        .unwrap()
        .unwrap();
    assert_eq!(opened.gen, 3);
}

#[test]
fn a_bump_of_the_generation_is_stored_too_and_undone_when_it_cannot_be() {
    let mut l = lab(0);
    let mut stored = Vec::new();
    let gen =
        l.st.bump_writer_gen_persisted("device-a", &l.steward.key, |b| {
            stored = b.to_vec();
            Ok(())
        })
        .unwrap();
    assert_eq!(gen, 1);
    let mut again = l.rebuilt();
    again
        .import_restore_ledger(&stored, &l.steward.certs())
        .unwrap();
    // The rebuilt steward's next generation is above the one that was issued, though the device is enrolled at 0.
    let request = l.request(1);
    let grant = again
        .issue_restore_grant(
            &l.steward.key,
            &l.steward.roster(),
            &request,
            LEDGER,
            |_| Ok(()),
        )
        .unwrap();
    let opened = grant
        .open(&l.steward.certs(), l.secrets.seal_key())
        .unwrap()
        .unwrap();
    assert_eq!(opened.gen, 2);
    // A bump that cannot be stored is not made.
    let e =
        l.st.bump_writer_gen_persisted("device-a", &l.steward.key, |_| {
            Err(D1Error::Durable("no space".into()))
        })
        .unwrap_err();
    assert!(matches!(e, D1Error::Durable(_)), "{e:?}");
    assert_eq!(l.st.writer_gen("device-a"), Some(1));
    assert!(l
        .st
        .bump_writer_gen_persisted("nobody", &l.steward.key, |_| Ok(()))
        .is_err());
}

#[test]
fn the_ledger_is_signed_by_the_steward_and_an_edited_or_foreign_one_is_refused() {
    let mut l = lab(1);
    for n in 1..=3u8 {
        let request = l.request(n);
        l.grant(&request).unwrap();
    }
    let ledger = l.st.export_restore_ledger(&l.steward.key);
    let certs = l.steward.certs();
    assert!(l.rebuilt().import_restore_ledger(&ledger, &certs).is_ok());
    // Every changed byte, anywhere, is refused; so is every truncation and a longer file.
    for i in 0..ledger.len() {
        let mut flipped = ledger.clone();
        flipped[i] ^= 0x01;
        let mut st = l.rebuilt();
        assert!(
            st.import_restore_ledger(&flipped, &certs).is_err(),
            "byte {i}"
        );
        assert_eq!(
            st.export_restore_ledger(&l.steward.key),
            l.rebuilt().export_restore_ledger(&l.steward.key),
            "a refusal changes nothing"
        );
    }
    for cut in 0..ledger.len() {
        assert!(l
            .rebuilt()
            .import_restore_ledger(&ledger[..cut], &certs)
            .is_err());
    }
    let mut longer = ledger.clone();
    longer.push(0);
    assert!(l.rebuilt().import_restore_ledger(&longer, &certs).is_err());
    // A device that holds no certificate for the steward cannot check it; another steward's ledger does not verify.
    let empty = CertStore::new(l.steward.vk());
    let e = l
        .rebuilt()
        .import_restore_ledger(&ledger, &empty)
        .unwrap_err();
    assert!(matches!(e, D1Error::UnknownCertificate(_)), "{e:?}");
    let sibling = l.steward.sibling();
    let foreign = l.st.export_restore_ledger(&sibling.key);
    let e = l
        .rebuilt()
        .import_restore_ledger(&foreign, &certs)
        .unwrap_err();
    assert!(matches!(e, D1Error::UnknownCertificate(_)), "{e:?}");
    // Another partition's ledger is refused as such.
    let other = l.steward.private("someone-else");
    let mut st = l.rebuilt();
    let e = st
        .import_restore_ledger(&other.export_restore_ledger(&l.steward.key), &certs)
        .unwrap_err();
    assert!(matches!(e, D1Error::InvalidPartition(_)), "{e:?}");
}

#[test]
fn a_ledger_that_lost_entries_is_refused_and_one_that_kept_them_loads() {
    let mut l = lab(1);
    let mut saved = vec![l.st.export_restore_ledger(&l.steward.key)];
    for n in 1..=3u8 {
        let request = l.request(n);
        let mut stored = Vec::new();
        l.grant_storing(&request, &mut stored).unwrap();
        saved.push(stored);
    }
    let certs = l.steward.certs();
    // A state that holds the newest refuses every older ledger, whatever it dropped, and takes the same one again.
    let mut st = l.rebuilt();
    st.import_restore_ledger(saved.last().unwrap(), &certs)
        .unwrap();
    let held = st.export_restore_ledger(&l.steward.key);
    for older in &saved[..saved.len() - 1] {
        let e = st.import_restore_ledger(older, &certs).unwrap_err();
        assert!(e.to_string().contains("lost entries"), "{e}");
        assert_eq!(st.export_restore_ledger(&l.steward.key), held);
    }
    st.import_restore_ledger(saved.last().unwrap(), &certs)
        .unwrap();
    assert_eq!(st.export_restore_ledger(&l.steward.key), held);
    // A state that holds an older one takes a newer.
    let mut st = l.rebuilt();
    st.import_restore_ledger(&saved[1], &certs).unwrap();
    st.import_restore_ledger(saved.last().unwrap(), &certs)
        .unwrap();
    assert_eq!(st.export_restore_ledger(&l.steward.key), held);
}

#[test]
fn the_cap_starts_again_when_a_device_that_left_is_enrolled_again() {
    let mut l = lab(0);
    let mut n = 0u32;
    let mut request = |l: &Lab| {
        n += 1;
        let mut nonce = [0u8; RESTORE_NONCE_LEN];
        nonce[..4].copy_from_slice(&n.to_be_bytes());
        RestoreRequest::sign(
            &l.steward.identity_of("device-a"),
            &l.steward.realm_id,
            &l.tag,
            "device-a",
            l.secrets.install_marker().as_bytes(),
            &nonce,
        )
        .unwrap()
    };
    for _ in 0..MAX_RESTORE_REQUESTS {
        let r = request(&l);
        l.grant(&r).unwrap();
    }
    let r = request(&l);
    assert!(l.grant(&r).is_err());
    // The device leaves and is enrolled again (a new seal key): the cap starts again.
    l.st.revoke_device(&l.steward.realm, &l.steward.key, LEDGER, "device-a")
        .unwrap();
    let back = DeviceSecrets::generate().unwrap();
    l.steward
        .enrol(&mut l.st, "device-a", back.seal_key().public())
        .unwrap();
    assert!(l.grant(&r).is_ok());
}

#[test]
fn a_ledger_signed_under_a_certificate_that_was_revoked_is_not_loaded_and_changes_nothing() {
    let mut l = lab(1);
    let mut stored = Vec::new();
    let request = l.request(1);
    l.grant_storing(&request, &mut stored).unwrap();
    // While the certificate is live the successor can load it.
    let sibling = l.steward.sibling();
    let mut certs = l.steward.certs();
    certs.add_certificate(sibling.key.cert()).unwrap();
    assert!(l.rebuilt().import_restore_ledger(&stored, &certs).is_ok());
    // The realm root revokes it, naming the successor: the ledger is refused, whatever the certificate store holds besides.
    let revoked = l.steward.key.cert().cert_serial;
    certs
        .apply_revocation(
            &l.steward
                .revocation(revoked, sibling.key.cert().cert_serial),
        )
        .unwrap();
    let mut st = l.rebuilt();
    let before = st.export_restore_ledger(&sibling.key);
    let e = st.import_restore_ledger(&stored, &certs).unwrap_err();
    assert_eq!(e, D1Error::RevokedCertificate(revoked));
    assert_eq!(st.export_restore_ledger(&sibling.key), before);
    // A ledger the successor signed itself loads, so a handover done while both were live carries on.
    let handed = {
        let mut st = l.rebuilt();
        let live = {
            let mut c = l.steward.certs();
            c.add_certificate(sibling.key.cert()).unwrap();
            c
        };
        st.import_restore_ledger(&stored, &live).unwrap();
        st.export_restore_ledger(&sibling.key)
    };
    assert!(l.rebuilt().import_restore_ledger(&handed, &certs).is_ok());
}

// ---- a steward that replaces another -----------------------------------------------------------------------------------

impl Lab {
    /// A successor steward state for the same partition, with the device enrolled again.
    fn successor(&self) -> PartitionState {
        let mut st = PartitionState::successor(
            &self.steward.realm,
            PartitionKind::person_private("person-a").unwrap(),
        )
        .unwrap();
        assert_eq!(st.tag(), &self.tag);
        assert!(!st.grants_open());
        self.steward
            .enrol(&mut st, "device-a", self.secrets.seal_key().public())
            .unwrap();
        st
    }

    fn answer(&self, st: &mut PartitionState, request: &RestoreRequest) -> D1Result<RestoreGrant> {
        st.issue_restore_grant(
            &self.steward.key,
            &self.steward.roster(),
            request,
            LEDGER,
            |_| Ok(()),
        )
    }
}

#[test]
fn a_successor_issues_nothing_until_it_has_loaded_the_ledger_and_then_goes_on_from_it() {
    let mut l = lab(2);
    let mut stored = Vec::new();
    let first = l.request(1);
    l.grant_storing(&first, &mut stored).unwrap();
    let mut st = l.successor();
    // Empty, it cannot answer a request or bump a generation, whoever asks.
    let second = l.request(2);
    assert_eq!(
        l.answer(&mut st, &second).unwrap_err(),
        D1Error::StewardNotInitialised
    );
    let e = st
        .bump_writer_gen_persisted("device-a", &l.steward.key, |_| Ok(()))
        .unwrap_err();
    assert_eq!(e, D1Error::StewardNotInitialised);
    assert_eq!(st.writer_gen("device-a"), Some(0));
    // A ledger that does not load (an edited one) does not open it.
    let mut edited = stored.clone();
    edited[40] ^= 1;
    assert!(st
        .import_restore_ledger(&edited, &l.steward.certs())
        .is_err());
    assert!(!st.grants_open());
    // The planned replacement: it loads what the predecessor stored, and the next generation is above the one issued.
    st.import_restore_ledger(&stored, &l.steward.certs())
        .unwrap();
    assert!(st.grants_open());
    let grant = l.answer(&mut st, &second).unwrap();
    let opened = grant
        .open(&l.steward.certs(), l.secrets.seal_key())
        .unwrap()
        .unwrap();
    assert_eq!(opened.gen, 4);
    // The first request is not answered again.
    assert!(matches!(
        l.answer(&mut st, &first).unwrap_err(),
        D1Error::RestoreRefused(_)
    ));
}

#[test]
fn after_a_compromise_a_successor_is_opened_only_when_the_partition_has_rotated_and_every_device_was_enrolled_after_it(
) {
    let l = lab(2);
    let mut st = l.successor();
    // Nothing has happened: it cannot be told the ledger is lost.
    assert_eq!(
        st.lift_after_compromise().unwrap_err(),
        D1Error::StewardNotInitialised
    );
    // Rotating is not enough while a device that was enrolled before the rotation is still in the roster.
    st.rotate(&l.steward.realm, &l.steward.key, LEDGER).unwrap();
    assert_eq!(
        st.lift_after_compromise().unwrap_err(),
        D1Error::StewardNotInitialised
    );
    assert!(!st.grants_open());
    // Without the old device, and with one enrolled after the rotation, it can be.
    st.revoke_device(&l.steward.realm, &l.steward.key, LEDGER, "device-a")
        .unwrap();
    let fresh = DeviceSecrets::generate().unwrap();
    l.steward
        .enrol(&mut st, "device-a", fresh.seal_key().public())
        .unwrap();
    st.lift_after_compromise().unwrap();
    assert!(st.grants_open());
    // It issues, and a state that is open is not changed by being told again.
    let request = RestoreRequest::sign(
        &l.steward.identity_of("device-a"),
        &l.steward.realm_id,
        &l.tag,
        "device-a",
        fresh.install_marker().as_bytes(),
        &[7; RESTORE_NONCE_LEN],
    )
    .unwrap();
    assert!(l.answer(&mut st.clone(), &request).is_ok());
    st.lift_after_compromise().unwrap();
}

#[test]
fn a_successor_lifted_after_a_compromise_never_issues_a_generation_the_earlier_steward_could_have()
{
    // The earlier steward had issued generations 0 to 3 to the unit's device root.
    let l = lab(3);
    let kind = || PartitionKind::person_private("person-a").unwrap();
    // A successor rebuilt from nothing: it rotates with an empty roster, the same unit (the same seal key and device
    // root) is enrolled again, and the operator says the ledger is lost. The roster cannot show that the root is new.
    let mut st = PartitionState::successor(&l.steward.realm, kind()).unwrap();
    st.rotate(&l.steward.realm, &l.steward.key, LEDGER).unwrap();
    l.steward
        .enrol(&mut st, "device-a", l.secrets.seal_key().public())
        .unwrap();
    st.lift_after_compromise().unwrap();
    // The device starts at the floor, so the key of generation 1 is not registered again.
    let floor = POST_COMPROMISE_GENERATION_FLOOR;
    assert_eq!(st.writer_gen("device-a"), Some(floor));
    let mut stored = Vec::new();
    let grant = st
        .issue_restore_grant(
            &l.steward.key,
            &l.steward.roster(),
            &l.request(1),
            LEDGER,
            |bytes| {
                stored = bytes.to_vec();
                Ok(())
            },
        )
        .unwrap();
    let opened = grant
        .open(&l.steward.certs(), l.secrets.seal_key())
        .unwrap()
        .unwrap();
    assert_eq!(opened.gen, floor + 1);
    // A device enrolled later, or enrolled again, starts at the floor too.
    let other = DeviceSecrets::generate().unwrap();
    l.steward
        .enrol(&mut st, "mars", other.seal_key().public())
        .unwrap();
    assert_eq!(st.writer_gen("mars"), Some(floor));
    let renewed = DeviceSecrets::generate().unwrap();
    l.steward
        .re_enrol(&mut st, "mars", renewed.seal_key().public())
        .unwrap();
    assert_eq!(st.writer_gen("mars"), Some(floor));
    // A steward rebuilt from the ledger it stored keeps the floor.
    let mut again = PartitionState::successor(&l.steward.realm, kind()).unwrap();
    again
        .import_restore_ledger(&stored, &l.steward.certs())
        .unwrap();
    l.steward
        .enrol(
            &mut again,
            "jupiter",
            DeviceSecrets::generate().unwrap().seal_key().public(),
        )
        .unwrap();
    assert_eq!(again.writer_gen("jupiter"), Some(floor));
    // Before the lift nothing is raised: a first steward starts devices at 0.
    let mut first = PartitionState::new(&l.steward.realm, kind()).unwrap();
    l.steward
        .enrol(&mut first, "device-a", l.secrets.seal_key().public())
        .unwrap();
    assert_eq!(first.writer_gen("device-a"), Some(0));
}

#[test]
fn the_generation_floor_is_in_a_ledger_saved_at_any_moment_after_the_lift() {
    let l = lab(3);
    let kind = || PartitionKind::person_private("person-a").unwrap();
    let floor = POST_COMPROMISE_GENERATION_FLOOR;
    let rebuilt = |stored: &[u8]| {
        let mut st = PartitionState::successor(&l.steward.realm, kind()).unwrap();
        st.import_restore_ledger(stored, &l.steward.certs())
            .unwrap();
        st
    };
    let lifted = || {
        let mut st = PartitionState::successor(&l.steward.realm, kind()).unwrap();
        st.rotate(&l.steward.realm, &l.steward.key, LEDGER).unwrap();
        st
    };
    // Saved right after the lift, with nobody in the roster: a steward rebuilt from it starts devices at the floor.
    let mut st = lifted();
    st.lift_after_compromise().unwrap();
    let mut again = rebuilt(&st.export_restore_ledger(&l.steward.key));
    l.steward
        .enrol(&mut again, "device-a", l.secrets.seal_key().public())
        .unwrap();
    assert_eq!(again.writer_gen("device-a"), Some(floor));
    // A device enrolled after the lift and a ledger saved before any grant or bump: the same.
    let mut st = lifted();
    st.lift_after_compromise().unwrap();
    l.steward
        .enrol(&mut st, "device-a", l.secrets.seal_key().public())
        .unwrap();
    let stored = st.export_restore_ledger(&l.steward.key);
    let mut again = rebuilt(&stored);
    l.steward
        .enrol(&mut again, "device-a", l.secrets.seal_key().public())
        .unwrap();
    assert_eq!(again.writer_gen("device-a"), Some(floor));
    let grant = again
        .issue_restore_grant(
            &l.steward.key,
            &l.steward.roster(),
            &l.request(1),
            LEDGER,
            |_| Ok(()),
        )
        .unwrap();
    let opened = grant
        .open(&l.steward.certs(), l.secrets.seal_key())
        .unwrap()
        .unwrap();
    assert_eq!(opened.gen, floor + 1);
}

/// Needs a ledger body written by hand and signed (`test-support`).
#[cfg(feature = "test-support")]
#[test]
fn a_ledger_with_a_floor_that_is_neither_zero_nor_the_one_this_crate_sets_is_refused() {
    let l = lab(0);
    let kind = || PartitionKind::person_private("person-a").unwrap();
    let mut body = Vec::new();
    body.extend_from_slice(b"benixos-d1 restore ledger v3\0");
    body.extend_from_slice(l.tag.as_bytes());
    body.extend_from_slice(&0u64.to_be_bytes());
    body.extend_from_slice(&7u32.to_be_bytes());
    body.extend_from_slice(&0u32.to_be_bytes());
    let odd = PartitionState::sign_restore_ledger_for_tests(&l.steward.key, body);
    let mut st = PartitionState::successor(&l.steward.realm, kind()).unwrap();
    assert!(matches!(
        st.import_restore_ledger(&odd, &l.steward.certs()),
        Err(D1Error::InvalidRestore(_))
    ));
}

#[test]
fn a_state_that_is_behind_what_was_published_issues_nothing() {
    let mut l = lab(0);
    for n in 1..=3u8 {
        let request = l.request(n);
        l.grant(&request).unwrap();
    }
    assert_eq!(l.st.restore_seq(), 3);
    let next = l.request(4);
    // What was published is at or below this state's own: nothing changes.
    l.st.require_restore_seq_at_least(3);
    l.st.require_restore_seq_at_least(1);
    assert!(l.grant(&next).is_ok());
    // What was published is ahead: refused, for a grant and for a bump, until a ledger that reaches it is loaded.
    l.st.require_restore_seq_at_least(9);
    let after = l.request(5);
    let e = l.grant(&after).unwrap_err();
    assert_eq!(
        e,
        D1Error::LedgerBehind {
            loaded: 4,
            published: 9
        }
    );
    let e =
        l.st.bump_writer_gen_persisted("device-a", &l.steward.key, |_| Ok(()))
            .unwrap_err();
    assert_eq!(
        e,
        D1Error::LedgerBehind {
            loaded: 4,
            published: 9
        }
    );
    // A lower report does not lower the requirement.
    l.st.require_restore_seq_at_least(2);
    assert!(l.grant(&after).is_err());
}

#[test]
fn two_steward_instances_are_joined_before_any_grant_and_the_join_never_lowers() {
    let mut l = lab(0);
    // Both start from the same ledger; each then answers a request of its own.
    let mut base = Vec::new();
    let r0 = l.request(1);
    l.grant_storing(&r0, &mut base).unwrap();
    let certs = l.steward.certs();
    let (mut a, mut b) = (l.rebuilt(), l.rebuilt());
    a.import_restore_ledger(&base, &certs).unwrap();
    b.import_restore_ledger(&base, &certs).unwrap();
    let (ra, rb) = (l.request(2), l.request(3));
    l.answer(&mut a, &ra).unwrap();
    l.answer(&mut b, &rb).unwrap();
    let (la, lb) = (
        a.export_restore_ledger(&l.steward.key),
        b.export_restore_ledger(&l.steward.key),
    );
    // Each lacks what the other answered: a strict import of the other's is refused, and nothing changes.
    let mut a2 = l.rebuilt();
    a2.import_restore_ledger(&la, &certs).unwrap();
    let e = a2.import_restore_ledger(&lb, &certs).unwrap_err();
    assert!(e.to_string().contains("lost entries"), "{e}");
    // The join takes both, and either order gives the same ledger.
    a2.merge_restore_ledger(&lb, &certs).unwrap();
    let mut b2 = l.rebuilt();
    b2.import_restore_ledger(&lb, &certs).unwrap();
    b2.merge_restore_ledger(&la, &certs).unwrap();
    let joined = a2.export_restore_ledger(&l.steward.key);
    assert_eq!(joined, b2.export_restore_ledger(&l.steward.key));
    // Both requests are answered in the join, and the next generation is above both, which were the same one.
    for r in [&ra, &rb] {
        assert!(matches!(
            l.answer(&mut a2, r).unwrap_err(),
            D1Error::RestoreRefused(_)
        ));
    }
    let next = l.request(4);
    let opened = l
        .answer(&mut a2, &next)
        .unwrap()
        .open(&certs, l.secrets.seal_key())
        .unwrap()
        .unwrap();
    assert_eq!(opened.gen, 3);
    // Joining an older ledger changes nothing, and a join initialises a successor as a load does.
    let held = a2.export_restore_ledger(&l.steward.key);
    a2.merge_restore_ledger(&base, &certs).unwrap();
    assert_eq!(a2.export_restore_ledger(&l.steward.key), held);
    let mut succ = l.successor();
    succ.merge_restore_ledger(&la, &certs).unwrap();
    assert!(succ.grants_open());
}

#[test]
fn a_successor_with_no_devices_is_opened_only_after_the_partition_rotated_and_a_re_enrolment_counts_by_when_it_was_made(
) {
    let l = lab(0);
    let realm = &l.steward.realm;
    let kind = || PartitionKind::person_private("person-a").unwrap();
    // An empty roster is not enough: the partition has to have rotated.
    let mut empty = PartitionState::successor(realm, kind()).unwrap();
    assert_eq!(
        empty.lift_after_compromise().unwrap_err(),
        D1Error::StewardNotInitialised
    );
    empty.rotate(realm, &l.steward.key, LEDGER).unwrap();
    empty.lift_after_compromise().unwrap();
    // A device enrolled again before the rotation is an old device still, however often it was enrolled.
    let again = || DeviceSecrets::generate().unwrap().seal_key().public();
    let mut before = l.successor();
    l.steward
        .re_enrol(&mut before, "device-a", again())
        .unwrap();
    before.rotate(realm, &l.steward.key, LEDGER).unwrap();
    assert_eq!(
        before.lift_after_compromise().unwrap_err(),
        D1Error::StewardNotInitialised
    );
    // One enrolled again after it is a new one.
    let mut after = l.successor();
    after.rotate(realm, &l.steward.key, LEDGER).unwrap();
    assert_eq!(
        after.lift_after_compromise().unwrap_err(),
        D1Error::StewardNotInitialised
    );
    l.steward.re_enrol(&mut after, "device-a", again()).unwrap();
    after.lift_after_compromise().unwrap();
}
