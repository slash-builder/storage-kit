//! A device restored from a backup writes again only on the steward's grant for its own request: the grant is bound to the
//! request's nonce, carries a generation above every generation ever issued to the device in the partition, and is used
//! once.

mod common;

use common::{Steward, LEDGER};
use storage_kit::d1::*;

const KEY: [u8; KEY_ID_LEN] = [0x4b; KEY_ID_LEN];

/// A device restored from a backup taken when the steward had issued generation 0, while the steward went on to issue
/// `used` more generations to the lost unit.
struct Lab {
    steward: Steward,
    st: PartitionState,
    /// The restored unit.
    secrets: DeviceSecrets,
    disk: MemoryDurable,
    outbox: Outbox<MemoryDurable>,
    ring: DeviceKeyring,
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
    let backup = secrets.to_bytes().to_vec();
    for _ in 0..used {
        steward.bump(&mut st, "device-a").unwrap();
    }
    let secrets = DeviceSecrets::from_bytes(&backup).unwrap();
    assert_eq!(secrets.restore_status(None), RestoreStatus::Restored);
    let mut ring = steward.keyring(DeviceSealKey::from_bytes(*secrets.seal_key().to_bytes()));
    let g = st
        .grant_epoch(&steward.realm, &steward.key, LEDGER, "device-a", 1)
        .unwrap();
    ring.accept(&g).unwrap();
    let disk = MemoryDurable::new();
    let outbox = Outbox::recover(disk.clone(), &secrets).unwrap();
    Lab {
        steward,
        st,
        secrets,
        disk,
        outbox,
        ring,
        tag,
    }
}

impl Lab {
    fn request(&mut self) -> RestoreRequest {
        let identity = self.steward.identity_of("device-a");
        self.outbox
            .request_restore(
                &identity,
                &self.steward.realm_id,
                "device-a",
                &self.tag,
                &self.secrets,
            )
            .unwrap()
    }

    fn grant(&mut self, request: &RestoreRequest) -> D1Result<RestoreGrant> {
        self.st.issue_restore_grant(
            &self.steward.key,
            &self.steward.roster(),
            request,
            LEDGER,
            |_| Ok(()),
        )
    }

    /// Accept `grant`, recording what the device would persist.
    fn accept(&mut self, grant: &RestoreGrant, persisted: &mut Vec<Vec<u8>>) -> D1Result<u32> {
        self.outbox
            .accept_restore(&mut self.secrets, &self.steward.certs(), grant, |s| {
                persisted.push(s.to_bytes().to_vec());
                Ok(())
            })
    }

    fn writer(&self, gen: u32) -> WriterKey {
        derive_writer_key(
            self.secrets.device_root(),
            &self.steward.realm_id,
            &self.tag,
            gen,
        )
    }

    /// A store that lists the device's writer key of generation `gen`.
    fn store(&self, gen: u32) -> CasMutableStore {
        let mut s = CasMutableStore::new(self.tag, self.steward.certs());
        s.add_list(&self.steward.list(&self.st, 1, &[&self.writer(gen)]))
            .unwrap();
        s
    }

    fn try_sign(&mut self, gen: u32) -> D1Result<SignedWrite> {
        let mut store = self.store(gen);
        let block = self.ring.seal_for_tag(&self.tag, 1, b"value").unwrap();
        let w = self.writer(gen);
        self.outbox
            .sign_write(&self.secrets, &mut store, &w, KEY, &block)
    }
}

#[test]
fn a_restored_device_signs_nothing_until_the_grant_for_its_request_is_accepted() {
    let mut l = lab(2);
    let request = l.request();
    assert_eq!(request.backup_id, *l.secrets.install_marker().as_bytes());
    assert!(l.outbox.restore_pending(&l.tag));
    // Whatever generation the device could derive a key for, it signs nothing while the restore is outstanding.
    for gen in [0, 2, 3] {
        assert!(matches!(l.try_sign(gen), Err(D1Error::RestorePending)));
    }
    assert!(l.outbox.unpublished().is_empty());
    // A restart does not forget it.
    l.outbox = Outbox::open(l.disk.clone(), &l.secrets, None).unwrap();
    assert!(l.outbox.restore_pending(&l.tag));
    assert!(matches!(l.try_sign(3), Err(D1Error::RestorePending)));

    let grant = l.grant(&request).unwrap();
    let mut persisted = vec![];
    // The steward had issued generations 1 and 2; the grant is above them, the backup recorded 0.
    assert_eq!(l.accept(&grant, &mut persisted).unwrap(), 3);
    assert_eq!(persisted.len(), 1);
    assert_eq!(
        DeviceSecrets::from_bytes(&persisted[0])
            .unwrap()
            .max_gen(&l.tag),
        Some(3)
    );
    assert_eq!(l.secrets.max_gen(&l.tag), Some(3));
    assert!(!l.outbox.restore_pending(&l.tag));
    // The partition's writes resume with the new generation's key, and the clearing is durable.
    let w = l.try_sign(3).unwrap();
    assert_eq!(w.record.wseq, 1);
    let reopened = Outbox::open(l.disk.clone(), &l.secrets, None).unwrap();
    assert!(!reopened.restore_pending(&l.tag));
}

#[test]
fn a_restored_unit_signs_in_no_partition_until_that_partition_is_restored() {
    let mut l = lab(1);
    let other = *l
        .steward
        .state_of(PartitionKind::person_private("other").unwrap())
        .tag();
    // Nothing was asked yet, and nothing signs anywhere.
    assert!(l.outbox.restore_required());
    assert!(l.outbox.restore_pending(&l.tag));
    assert!(l.outbox.restore_pending(&other));
    assert!(matches!(l.try_sign(2), Err(D1Error::RestorePending)));
    // The restore of one partition frees that one only, and the requirement survives a restart.
    let request = l.request();
    let grant = l.grant(&request).unwrap();
    let mut persisted = vec![];
    l.accept(&grant, &mut persisted).unwrap();
    l.outbox = Outbox::open(l.disk.clone(), &l.secrets, None).unwrap();
    assert!(!l.outbox.restore_pending(&l.tag));
    assert!(l.outbox.restore_pending(&other));
    assert!(l.try_sign(2).is_ok());
    // The requirement ends when the caller says every partition it writes to is restored, not before.
    assert!(matches!(
        l.outbox.finish_restore(&l.secrets, &[l.tag, other]),
        Err(D1Error::RestorePending)
    ));
    assert!(l.outbox.restore_required());
    l.outbox.finish_restore(&l.secrets, &[l.tag]).unwrap();
    assert!(!l.outbox.restore_required());
    assert!(!l.outbox.restore_pending(&other));
    // Opened as installed afterwards, nothing is required.
    let reopened = Outbox::open(
        l.disk.clone(),
        &l.secrets,
        Some(&l.secrets.install_marker()),
    )
    .unwrap();
    assert!(!reopened.restore_required());
    assert!(!reopened.restore_pending(&other));
}

#[test]
fn a_requirement_stays_until_it_is_finished_and_a_partition_is_not_restored_twice() {
    let mut l = lab(1);
    let request = l.request();
    let grant = l.grant(&request).unwrap();
    let mut persisted = vec![];
    l.accept(&grant, &mut persisted).unwrap();
    // Opened as installed after a restart that did not finish: the requirement is still recorded.
    l.outbox = Outbox::open(
        l.disk.clone(),
        &l.secrets,
        Some(&l.secrets.install_marker()),
    )
    .unwrap();
    assert!(l.outbox.restore_required());
    // Opened as restored again (the marker was not stored): the partition that was restored is not asked again.
    l.outbox = Outbox::open(l.disk.clone(), &l.secrets, None).unwrap();
    assert!(!l.outbox.restore_pending(&l.tag));
    let identity = l.steward.identity_of("device-a");
    let again = l.outbox.request_restore(
        &identity,
        &l.steward.realm_id,
        "device-a",
        &l.tag,
        &l.secrets,
    );
    assert!(
        matches!(again, Err(D1Error::InvalidRestore(_))),
        "{again:?}"
    );
    // A unit that is installed has no requirement, and finishing one is a no-op.
    let mut fresh_unit = common::new_outbox();
    assert!(!fresh_unit.restore_required());
    fresh_unit.finish_restore(&l.secrets, &[l.tag]).unwrap();
    // A requirement that cannot be made durable is an error, not an outbox that signs.
    let disk = MemoryDurable::new();
    disk.fail_in(0, false);
    assert!(Outbox::recover(disk.clone(), &l.secrets).is_err());
    assert!(disk.bytes().is_none());
    // The same when a unit that was installed is opened as restored: the requirement is not in force if it was not stored.
    let installed = MemoryDurable::new();
    let unit = common::test_unit();
    Outbox::create(installed.clone(), &unit).unwrap();
    let before = installed.bytes();
    installed.fail_in(0, false);
    assert!(Outbox::open(installed.clone(), &unit, None).is_err());
    assert_eq!(installed.bytes(), before);
}

#[test]
fn a_secret_is_not_written_while_the_partition_is_not_restored_and_is_written_after() {
    let mut l = lab(1);
    let mut store = l.steward.secret_store_with(&l.st, &[&l.writer(2)]);
    let fr = common::fresh(&l.st, 1);
    let w = l.writer(2);
    // The writer is listed, the floor is fresh and the device holds the epoch key; the only thing missing is the restore.
    let err = store
        .create(
            &l.ring,
            &w,
            &mut l.outbox,
            &l.secrets,
            "wifi",
            b"hunter2",
            &fr,
        )
        .unwrap_err();
    assert!(matches!(err, D1Error::RestorePending), "{err:?}");
    assert!(l.outbox.unpublished().is_empty());
    let request = l.request();
    let err = store
        .create(
            &l.ring,
            &w,
            &mut l.outbox,
            &l.secrets,
            "wifi",
            b"hunter2",
            &fr,
        )
        .unwrap_err();
    assert!(matches!(err, D1Error::RestorePending), "{err:?}");
    let grant = l.grant(&request).unwrap();
    let mut persisted = vec![];
    l.accept(&grant, &mut persisted).unwrap();
    let (_, record) = store
        .create(
            &l.ring,
            &w,
            &mut l.outbox,
            &l.secrets,
            "wifi",
            b"hunter2",
            &fr,
        )
        .unwrap();
    assert_eq!(record.wseq, 1);
}

#[test]
fn the_grant_answers_the_outstanding_request_only() {
    let mut l = lab(2);
    let first = l.request();
    let second = l.request();
    assert_ne!(first.nonce, second.nonce);
    let for_first = l.grant(&first).unwrap();
    let mut persisted = vec![];
    let e = l.accept(&for_first, &mut persisted).unwrap_err();
    assert!(matches!(e, D1Error::InvalidRestore(_)), "{e:?}");
    assert!(persisted.is_empty());
    assert!(l.outbox.restore_pending(&l.tag));
    assert_eq!(l.secrets.max_gen(&l.tag), Some(0));
    assert!(matches!(l.try_sign(4), Err(D1Error::RestorePending)));

    // The steward's second answer is above the first: every generation ever issued counts.
    let for_second = l.grant(&second).unwrap();
    assert_eq!(l.accept(&for_second, &mut persisted).unwrap(), 4);
    assert!(!l.outbox.restore_pending(&l.tag));

    // The same grant does nothing a second time.
    let e = l.accept(&for_second, &mut persisted).unwrap_err();
    assert!(matches!(e, D1Error::InvalidRestore(_)), "{e:?}");
    // And does not answer a newer request (made after the requirement ended).
    l.outbox.finish_restore(&l.secrets, &[l.tag]).unwrap();
    l.request();
    let e = l.accept(&for_second, &mut persisted).unwrap_err();
    assert!(matches!(e, D1Error::InvalidRestore(_)), "{e:?}");
    assert!(l.outbox.restore_pending(&l.tag));
    assert_eq!(persisted.len(), 1);
}

#[test]
fn a_grant_for_another_device_clears_nothing() {
    let mut l = lab(1);
    let mut mars = DeviceSecrets::generate().unwrap();
    l.steward
        .enrol(&mut l.st, "mars", mars.seal_key().public())
        .unwrap();
    mars.record_gen_persisted(l.tag, 0, |_| Ok(())).unwrap();
    let mars_request = RestoreRequest::sign(
        &l.steward.identity_of("mars"),
        &l.steward.realm_id,
        &l.tag,
        "mars",
        mars.install_marker().as_bytes(),
        &[7; RESTORE_NONCE_LEN],
    )
    .unwrap();
    let mars_grant = l.grant(&mars_request).unwrap();
    l.request();
    let mut persisted = vec![];
    let e = l.accept(&mars_grant, &mut persisted).unwrap_err();
    assert!(matches!(e, D1Error::InvalidRestore(_)), "{e:?}");
    assert!(persisted.is_empty());
    assert!(l.outbox.restore_pending(&l.tag));
}

#[test]
fn the_generation_is_above_every_one_ever_issued_even_after_the_device_left_and_came_back() {
    let mut l = lab(0);
    for _ in 0..5 {
        l.steward.bump(&mut l.st, "device-a").unwrap();
    }
    l.st.revoke_device(&l.steward.realm, &l.steward.key, LEDGER, "device-a")
        .unwrap();
    assert_eq!(l.st.writer_gen("device-a"), None);
    // It comes back as a new unit under the same device id.
    let mut again = DeviceSecrets::generate().unwrap();
    l.steward
        .enrol(&mut l.st, "device-a", again.seal_key().public())
        .unwrap();
    assert_eq!(l.st.writer_gen("device-a"), Some(0));
    again.record_gen_persisted(l.tag, 0, |_| Ok(())).unwrap();
    l.secrets = again;
    let request = l.request();
    let grant = l.grant(&request).unwrap();
    let mut persisted = vec![];
    assert_eq!(l.accept(&grant, &mut persisted).unwrap(), 6);
    assert_eq!(l.st.writer_gen("device-a"), Some(6));
}

#[test]
fn the_local_floor_is_checked_and_a_refused_grant_leaves_the_restore_outstanding() {
    let mut l = lab(0);
    // The unit recorded generation 7 itself; a grant of generation 1 is not above it.
    l.secrets
        .record_gen_persisted(l.tag, 7, |_| Ok(()))
        .unwrap();
    let request = l.request();
    let grant = l.grant(&request).unwrap();
    let mut persisted = vec![];
    let e = l.accept(&grant, &mut persisted).unwrap_err();
    assert!(matches!(e, D1Error::InvalidRestore(_)), "{e:?}");
    assert!(persisted.is_empty());
    assert_eq!(l.secrets.max_gen(&l.tag), Some(7));
    assert!(l.outbox.restore_pending(&l.tag));
    assert!(matches!(l.try_sign(1), Err(D1Error::RestorePending)));
}

#[test]
fn an_epoch_grant_with_a_higher_generation_does_not_clear_a_restore() {
    let mut l = lab(2);
    l.request();
    l.steward.bump(&mut l.st, "device-a").unwrap();
    let g =
        l.st.grant_epoch(&l.steward.realm, &l.steward.key, LEDGER + 1, "device-a", 1)
            .unwrap();
    l.ring.accept(&g).unwrap();
    assert_eq!(l.ring.granted_gen(&l.tag, 1), Some(3));
    assert!(l.secrets.clears_restore(&l.tag, 3));
    // Only the grant for the request clears it.
    assert!(l.outbox.restore_pending(&l.tag));
    assert!(matches!(l.try_sign(3), Err(D1Error::RestorePending)));
}

#[test]
fn the_generation_is_durable_before_the_restore_is_cleared() {
    let mut l = lab(1);
    let request = l.request();
    let grant = l.grant(&request).unwrap();
    // The secrets cannot be made durable: nothing changes, and the same grant is still good.
    let certs = l.steward.certs();
    let e = l
        .outbox
        .accept_restore(&mut l.secrets, &certs, &grant, |_| {
            Err(D1Error::Durable("no space".into()))
        })
        .unwrap_err();
    assert!(matches!(e, D1Error::Durable(_)), "{e:?}");
    assert_eq!(l.secrets.max_gen(&l.tag), Some(0));
    assert!(l.outbox.restore_pending(&l.tag));
    assert!(matches!(l.try_sign(2), Err(D1Error::RestorePending)));
    let mut persisted = vec![];
    assert_eq!(l.accept(&grant, &mut persisted).unwrap(), 2);

    // The restore cannot be cleared on disk: the error says so, and a restart finds it outstanding again.
    let mut l = lab(1);
    let request = l.request();
    let grant = l.grant(&request).unwrap();
    l.disk.fail_in(0, false);
    let mut persisted = vec![];
    let e = l.accept(&grant, &mut persisted).unwrap_err();
    assert!(matches!(e, D1Error::Durable(_)), "{e:?}");
    assert_eq!(persisted.len(), 1);
    let reopened = Outbox::open(l.disk.clone(), &l.secrets, None).unwrap();
    assert!(reopened.restore_pending(&l.tag));
}

#[test]
fn a_request_that_cannot_be_made_durable_is_not_handed_out() {
    let mut l = lab(1);
    let before = l.disk.bytes();
    l.disk.fail_in(0, false);
    let identity = l.steward.identity_of("device-a");
    let e = l
        .outbox
        .request_restore(
            &identity,
            &l.steward.realm_id,
            "device-a",
            &l.tag,
            &l.secrets,
        )
        .unwrap_err();
    assert!(matches!(e, D1Error::Durable(_)), "{e:?}");
    assert_eq!(l.disk.bytes(), before, "nothing was stored");
    assert!(Outbox::open(l.disk.clone(), &l.secrets, None).is_ok());
}

#[test]
fn a_grant_signed_by_a_certificate_the_device_does_not_hold_is_refused() {
    let mut l = lab(1);
    let request = l.request();
    let grant = l.grant(&request).unwrap();
    let mut persisted = vec![];
    // A device that holds no certificate cannot verify the grant.
    let empty = CertStore::new(l.steward.vk());
    let e = l
        .outbox
        .accept_restore(&mut l.secrets, &empty, &grant, |s| {
            persisted.push(s.to_bytes().to_vec());
            Ok(())
        })
        .unwrap_err();
    assert!(matches!(e, D1Error::UnknownCertificate(_)), "{e:?}");
    assert!(persisted.is_empty());
    assert!(l.outbox.restore_pending(&l.tag));
}

#[test]
fn the_steward_answers_only_a_request_from_an_enrolled_device_with_the_listed_key_for_this_partition(
) {
    let mut l = lab(1);
    let request = l.request();
    l.grant(&request).unwrap();
    // A request is answered once.
    let e = l.grant(&request).unwrap_err();
    assert!(matches!(e, D1Error::RestoreRefused(_)), "{e:?}");
    assert_eq!(l.st.writer_gen("device-a"), Some(2));

    let nonce = [9u8; RESTORE_NONCE_LEN];
    let marker = *l.secrets.install_marker().as_bytes();
    let (realm_id, tag) = (l.steward.realm_id, l.tag);
    let signed_by = |key: &ed25519_dalek::SigningKey, id: &str, tag: &PartitionTag| {
        RestoreRequest::sign(key, &realm_id, tag, id, &marker, &nonce).unwrap()
    };
    // Another key than the roster lists for the device.
    let stranger = common::signer();
    let e = l
        .grant(&signed_by(&stranger, "device-a", &tag))
        .unwrap_err();
    assert!(matches!(e, D1Error::BadSignature), "{e:?}");
    // The request is for another partition.
    let identity = l.steward.identity_of("device-a");
    let other_tag = *l.steward.private("someone").tag();
    let e = l
        .grant(&signed_by(&identity, "device-a", &other_tag))
        .unwrap_err();
    assert!(matches!(e, D1Error::InvalidPartition(_)), "{e:?}");
    // A device in the roster that is not enrolled in the partition.
    let ghost = l.steward.identity_of("ghost");
    let e = l.grant(&signed_by(&ghost, "ghost", &tag)).unwrap_err();
    assert!(matches!(e, D1Error::KeyMissing(_)), "{e:?}");
    // A device the roster does not list.
    let unlisted = common::signer();
    let e = l.grant(&signed_by(&unlisted, "nobody", &tag)).unwrap_err();
    assert!(matches!(e, D1Error::KeyMissing(_)), "{e:?}");
    // A request signed for another realm.
    let wrong_realm =
        RestoreRequest::sign(&identity, &[5u8; 32], &l.tag, "device-a", &marker, &nonce).unwrap();
    let e = l.grant(&wrong_realm).unwrap_err();
    assert!(matches!(e, D1Error::BadSignature), "{e:?}");
    // None of the refusals changed what the steward issues next.
    assert_eq!(l.st.writer_gen("device-a"), Some(2));
    let fine = signed_by(&identity, "device-a", &tag);
    assert!(l.grant(&fine).is_ok());
    assert_eq!(l.st.writer_gen("device-a"), Some(3));
}

#[test]
fn the_steward_answers_a_bounded_number_of_requests_per_device() {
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
    assert_eq!(
        l.st.writer_gen("device-a"),
        Some(MAX_RESTORE_REQUESTS as u32)
    );
}

#[test]
fn requests_and_grants_are_read_strictly_and_a_changed_byte_is_never_accepted() {
    let mut l = lab(1);
    let request = l.request();
    let bytes = request.to_bytes();
    assert_eq!(RestoreRequest::from_bytes(&bytes).unwrap(), request);
    for cut in 0..bytes.len() {
        assert!(
            RestoreRequest::from_bytes(&bytes[..cut]).is_err(),
            "cut {cut}"
        );
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(RestoreRequest::from_bytes(&longer).is_err());
    let identity = l.steward.identity_of("device-a");
    let public = identity.verifying_key().to_bytes();
    request.verify(&l.steward.realm_id, &public).unwrap();
    for i in 0..bytes.len() {
        let mut flipped = bytes.clone();
        flipped[i] ^= 1;
        let accepted = RestoreRequest::from_bytes(&flipped)
            .and_then(|r| r.verify(&l.steward.realm_id, &public))
            .is_ok();
        assert!(!accepted, "byte {i}");
    }

    let grant = l.grant(&request).unwrap();
    let bytes = grant.to_bytes();
    assert_eq!(RestoreGrant::from_bytes(&bytes).unwrap(), grant);
    let certs = l.steward.certs();
    let opened = grant.open(&certs, l.secrets.seal_key()).unwrap().unwrap();
    assert_eq!(opened.nonce, request.nonce);
    assert_eq!(opened.gen, 2);
    assert_eq!(opened.tag, l.tag);
    for cut in 0..bytes.len() {
        assert!(
            RestoreGrant::from_bytes(&bytes[..cut]).is_err(),
            "cut {cut}"
        );
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(RestoreGrant::from_bytes(&longer).is_err());
    for i in 0..bytes.len() {
        let mut flipped = bytes.clone();
        flipped[i] ^= 1;
        let opened =
            RestoreGrant::from_bytes(&flipped).and_then(|g| g.open(&certs, l.secrets.seal_key()));
        assert!(opened.is_err(), "byte {i}");
    }
    // A grant is for the device that holds the seal key and for nobody else.
    let stranger = DeviceSealKey::generate().unwrap();
    assert!(grant.open(&certs, &stranger).unwrap().is_none());
    // The grant's bytes show neither the nonce nor the generation.
    assert!(!common::contains(&bytes, &request.nonce));
}

#[test]
fn a_generation_issued_by_a_restore_grant_is_never_issued_again_after_the_device_left_and_came_back(
) {
    let mut l = lab(0);
    let request = l.request();
    l.grant(&request).unwrap();
    assert_eq!(l.st.writer_gen("device-a"), Some(1));
    l.st.revoke_device(&l.steward.realm, &l.steward.key, LEDGER, "device-a")
        .unwrap();
    let mut again = DeviceSecrets::generate().unwrap();
    l.steward
        .enrol(&mut l.st, "device-a", again.seal_key().public())
        .unwrap();
    again.record_gen_persisted(l.tag, 0, |_| Ok(())).unwrap();
    l.secrets = again;
    let request = l.request();
    let grant = l.grant(&request).unwrap();
    let mut persisted = vec![];
    assert_eq!(l.accept(&grant, &mut persisted).unwrap(), 2);
}

#[test]
fn a_device_waits_on_a_bounded_number_of_restores() {
    let mut l = lab(0);
    let identity = l.steward.identity_of("device-a");
    for n in 0..MAX_RESTORES as u32 {
        let mut tag = [0u8; PARTITION_TAG_LEN];
        tag[..4].copy_from_slice(&n.to_be_bytes());
        l.outbox
            .request_restore(
                &identity,
                &l.steward.realm_id,
                "device-a",
                &PartitionTag::from_bytes(tag),
                &l.secrets,
            )
            .unwrap();
    }
    let e = l
        .outbox
        .request_restore(
            &identity,
            &l.steward.realm_id,
            "device-a",
            &PartitionTag::from_bytes([0xff; PARTITION_TAG_LEN]),
            &l.secrets,
        )
        .unwrap_err();
    assert!(matches!(e, D1Error::TooLarge(_)), "{e:?}");
    // A new request for a partition already waited on replaces its nonce and is not refused.
    assert!(l
        .outbox
        .request_restore(
            &identity,
            &l.steward.realm_id,
            "device-a",
            &PartitionTag::from_bytes([0; PARTITION_TAG_LEN]),
            &l.secrets,
        )
        .is_ok());
}

/// A restored unit with four partitions: `a` signed in with a generation recorded, `b` signed in with none recorded in the
/// backup it was restored from, `c` a generation recorded and never signed in, `d` nothing yet.
struct Four {
    steward: Steward,
    parts: Vec<PartitionState>,
    tags: Vec<PartitionTag>,
    secrets: DeviceSecrets,
    outbox: Outbox<MemoryDurable>,
}

fn four() -> Four {
    let steward = Steward::new();
    let mut parts: Vec<PartitionState> = ["a", "b", "c", "d"]
        .iter()
        .map(|n| steward.private(n))
        .collect();
    let tags: Vec<PartitionTag> = parts.iter().map(|p| *p.tag()).collect();
    let mut secrets = DeviceSecrets::generate().unwrap();
    let disk = MemoryDurable::new();
    let mut outbox = Outbox::create(disk.clone(), &secrets).unwrap();
    let mut ring = steward.keyring(DeviceSealKey::from_bytes(*secrets.seal_key().to_bytes()));
    for st in &mut parts {
        steward
            .enrol(st, "device-a", secrets.seal_key().public())
            .unwrap();
        let g = st
            .grant_epoch(&steward.realm, &steward.key, LEDGER, "device-a", 1)
            .unwrap();
        ring.accept(&g).unwrap();
    }
    secrets
        .record_gen_persisted(tags[0], 0, |_| Ok(()))
        .unwrap();
    secrets
        .record_gen_persisted(tags[2], 0, |_| Ok(()))
        .unwrap();
    // The backup the unit is restored from is taken here: `b`'s generation is recorded after it.
    let backup = secrets.to_bytes().to_vec();
    secrets
        .record_gen_persisted(tags[1], 0, |_| Ok(()))
        .unwrap();
    for st in &parts[..2] {
        let w = derive_writer_key(secrets.device_root(), &steward.realm_id, st.tag(), 0);
        let mut store = CasMutableStore::new(*st.tag(), steward.certs());
        store.add_list(&steward.list(st, 1, &[&w])).unwrap();
        let block = ring.seal_for_tag(st.tag(), 1, b"value").unwrap();
        outbox
            .sign_write(&secrets, &mut store, &w, KEY, &block)
            .unwrap();
    }
    // It is restored, from the backup: its secrets do not record a generation for `b`, which the outbox has signed in.
    let secrets = DeviceSecrets::from_bytes(&backup).unwrap();
    assert_eq!(secrets.max_gen(&tags[1]), None);
    let outbox = Outbox::open(disk, &secrets, None).unwrap();
    Four {
        steward,
        parts,
        tags,
        secrets,
        outbox,
    }
}

impl Four {
    fn ask(&mut self, i: usize) -> RestoreRequest {
        self.outbox
            .request_restore(
                &self.steward.identity_of("device-a"),
                &self.steward.realm_id,
                "device-a",
                &self.tags[i],
                &self.secrets,
            )
            .unwrap()
    }

    /// Ask for the restore of partition `i` and accept the steward's answer.
    fn restore(&mut self, i: usize) {
        let request = self.ask(i);
        let grant = self.parts[i]
            .issue_restore_grant(
                &self.steward.key,
                &self.steward.roster(),
                &request,
                LEDGER,
                |_| Ok(()),
            )
            .unwrap();
        self.outbox
            .accept_restore(&mut self.secrets, &self.steward.certs(), &grant, |_| Ok(()))
            .unwrap();
    }

    fn finish(&mut self, named: &[usize]) -> D1Result<()> {
        let tags: Vec<PartitionTag> = named.iter().map(|&i| self.tags[i]).collect();
        self.outbox.finish_restore(&self.secrets, &tags)
    }
}

#[test]
fn a_restore_waits_for_a_partition_that_has_a_request_outstanding() {
    let mut f = four();
    // `d` is asked for and not answered; `a`, `b` and `c` are restored.
    f.ask(3);
    for i in 0..3 {
        f.restore(i);
    }
    // Left out, or named and not restored: not finished.
    assert_eq!(f.finish(&[0, 1, 2]), Err(D1Error::RestorePending));
    assert_eq!(f.finish(&[0, 1, 2, 3]), Err(D1Error::RestorePending));
    f.restore(3);
    assert_eq!(f.finish(&[]), Err(D1Error::RestorePending));
    f.finish(&[0, 1, 2, 3]).unwrap();
    assert!(!f.outbox.restore_required());
}

#[test]
fn a_restore_waits_for_a_partition_that_holds_a_generation_though_the_unit_never_signed_in_it() {
    let mut f = four();
    // `a`, `b` and `d` are restored; `c` holds a generation and was never signed in.
    f.restore(0);
    f.restore(1);
    f.restore(3);
    assert_eq!(f.finish(&[0, 1, 3]), Err(D1Error::RestorePending));
    assert_eq!(f.finish(&[0, 1, 2, 3]), Err(D1Error::RestorePending));
    f.restore(2);
    f.finish(&[0, 1, 2, 3]).unwrap();
    assert!(!f.outbox.restore_required());
}

#[test]
fn a_restore_waits_for_a_partition_the_unit_signed_in_even_when_no_generation_is_recorded_for_it() {
    let mut f = four();
    // `a`, `c` and `d` are restored; `b` was signed in, and no generation is recorded for it.
    f.restore(0);
    f.restore(2);
    f.restore(3);
    assert_eq!(f.finish(&[0, 2, 3]), Err(D1Error::RestorePending));
    assert_eq!(f.finish(&[0, 1, 2, 3]), Err(D1Error::RestorePending));
    f.restore(1);
    f.finish(&[0, 1, 2, 3]).unwrap();
    assert!(!f.outbox.restore_required());
}

#[test]
fn a_partition_with_no_recorded_generation_stays_closed_when_the_restore_is_finished() {
    let mut l = lab(1);
    let other = l
        .steward
        .state_of(PartitionKind::person_private("other").unwrap());
    // The restored partition is restored and the requirement is finished.
    let request = l.request();
    let grant = l.grant(&request).unwrap();
    let mut persisted = vec![];
    l.accept(&grant, &mut persisted).unwrap();
    l.outbox.finish_restore(&l.secrets, &[l.tag]).unwrap();
    assert!(!l.outbox.restore_required());
    // The partition it restored signs, with the generation it was given.
    assert!(l.try_sign(2).is_ok());
    // A partition the secrets record no generation for does not: nothing in the outbox opens it.
    assert!(l.secrets.max_gen(other.tag()).is_none());
    let w = l.writer(2);
    let mut store = CasMutableStore::new(*other.tag(), l.steward.certs());
    store.add_list(&l.steward.list(&other, 1, &[&w])).unwrap();
    // (the keyring holds no epoch key of that partition either; a block of its tag is made directly)
    let key = KEpoch::generate().unwrap();
    let block = D1Block::seal(other.tag(), 1, &key, b"value").unwrap();
    let e = l
        .outbox
        .sign_write(&l.secrets, &mut store, &w, KEY, &block)
        .unwrap_err();
    assert_eq!(e, D1Error::NoWriterGeneration);
}
