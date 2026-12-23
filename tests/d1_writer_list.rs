//! The writer list: exact bytes, parse rules, strict signature checks, and what the certificate facts a replica holds make
//! of a list (live, void, pending, or never counting).
//!
//! The vectors in `tests/vectors/d1_record_and_list_kat.json` were produced by a separate program (Ed25519 by two
//! independent implementations, BLAKE3 in pure Python) written from the format description before this code existed.

use ed25519_dalek::SigningKey;
use serde_json::Value;
use storage_kit::d1::*;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/d1_record_and_list_kat.json")).unwrap()
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn a32(v: &Value) -> [u8; 32] {
    hx(v).try_into().unwrap()
}

fn tag_of(v: &Value, field: &str) -> PartitionTag {
    PartitionTag::from_bytes(hx(&v[field]).try_into().unwrap())
}

struct World {
    v: Value,
    root: RealmRoot,
    realm_id: [u8; 32],
    tag: PartitionTag,
    cert: StewardCert,
    steward: StewardSigner,
}

fn world() -> World {
    let v = vectors();
    let realm_id = a32(&v["realm_id"]);
    let root = RealmRoot::from_bytes(&a32(&v["realm_root_pub"]), realm_id).unwrap();
    let cert = StewardCert::from_bytes(&hx(&v["steward_cert"])).unwrap();
    let steward = StewardSigner::new(
        SigningKey::from_bytes(&a32(&v["steward_seed"])),
        cert.clone(),
    )
    .unwrap();
    let tag = tag_of(&v, "tag");
    World {
        v,
        root,
        realm_id,
        tag,
        cert,
        steward,
    }
}

impl World {
    fn certs(&self) -> CertStore {
        let mut c = CertStore::new(self.root);
        c.add_certificate(&self.cert).unwrap();
        c
    }
}

fn writers_of(l: &Value) -> Vec<[u8; 32]> {
    l["writers"].as_array().unwrap().iter().map(a32).collect()
}

#[test]
fn the_golden_lists_match_an_independent_construction_byte_for_byte() {
    let w = world();
    let mut sizes = Vec::new();
    for l in w.v["lists"].as_array().unwrap() {
        let list = WriterList::issue(
            &w.steward,
            &w.realm_id,
            &w.tag,
            l["epoch"].as_u64().unwrap(),
            &writers_of(l),
        )
        .unwrap();
        assert_eq!(
            hex::encode(list.signing_bytes()),
            l["signed"],
            "{}",
            l["name"]
        );
        assert_eq!(hex::encode(list.to_bytes()), l["wire"], "{}", l["name"]);
        assert_eq!(hex::encode(list.list_id()), l["list_id"], "{}", l["name"]);
        assert_eq!(hex::encode(list.signature), l["sig"]);
        assert_eq!(list.steward_cert_serial, 5);
        let parsed = WriterList::from_bytes(&hx(&l["wire"])).unwrap();
        assert_eq!(parsed, list);
        assert_eq!(
            parsed.standing(&w.certs(), &w.tag, 16).unwrap(),
            ListStanding::Live
        );
        sizes.push(list.to_bytes().len());
    }
    // 125 + 32 n: an empty list, one writer, sixteen writers.
    assert_eq!(sizes, [125, 125 + 32, 125 + 512]);
    assert_eq!(WRITER_LIST_MIN_LEN, 125);
    assert_eq!(WRITER_LIST_MAX_LEN, 637);
    assert_eq!(MAX_LIST_WRITERS, 16);
}

#[test]
fn an_empty_list_is_a_list() {
    let w = world();
    let empty = &w.v["lists"][0];
    assert_eq!(empty["writers"].as_array().unwrap().len(), 0);
    let l = WriterList::from_bytes(&hx(&empty["wire"])).unwrap();
    assert!(l.writers.is_empty());
    assert_eq!(l.epoch, 2);
}

#[test]
fn the_list_id_names_the_wire_form_and_the_signing_domain_is_not_the_id_domain() {
    let w = world();
    let l = WriterList::from_bytes(&hx(&w.v["lists"][1]["wire"])).unwrap();
    let mut h = blake3::Hasher::new();
    h.update(b"benixos-d1 v4 writer list id\0");
    h.update(&l.to_bytes());
    assert_eq!(l.list_id(), *h.finalize().as_bytes());
    assert!(l
        .signing_bytes()
        .starts_with(b"benixos-d1 v4 writer list\0"));
    // The same body under a second signature has another list id (it is a storage name, not an identity).
    let mut again = l.clone();
    again.signature[3] ^= 1;
    assert_ne!(again.list_id(), l.list_id());
}

#[test]
fn issuing_sorts_and_de_duplicates_and_refuses_what_could_never_be_listed() {
    let w = world();
    let a: Vec<[u8; 32]> = (0u8..20).map(|i| [i + 1; 32]).collect();
    let issue =
        |epoch, ws: &[[u8; 32]]| WriterList::issue(&w.steward, &w.realm_id, &w.tag, epoch, ws);
    let l = issue(1, &[a[2], a[0], a[1], a[0]]).unwrap();
    assert_eq!(l.writers, vec![a[0], a[1], a[2]]);
    assert_eq!(issue(1, &a[..16]).unwrap().writers.len(), 16);
    assert!(issue(1, &a[..17]).is_err());
    assert!(issue(0, &a[..1]).is_err());
    assert!(issue(1, &[]).is_ok());
    assert!(issue(u64::MAX, &[]).is_ok());
}

#[test]
fn a_list_that_breaks_a_parse_rule_is_refused_whatever_its_signature() {
    let w = world();
    let negatives = w.v["list_parse_negatives"].as_array().unwrap();
    assert!(negatives.len() >= 8);
    for n in negatives {
        assert!(
            matches!(
                WriterList::from_bytes(&hx(&n["wire"])),
                Err(D1Error::InvalidWriterList(_))
            ),
            "{}: {}",
            n["name"],
            n["why"]
        );
    }
}

#[test]
fn verification_is_strict_a_non_canonical_s_and_a_small_order_r_are_refused() {
    let w = world();
    let certs = w.certs();
    let negatives: Vec<&Value> = w.v["strict_negatives"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| n["object"] == "list")
        .collect();
    assert_eq!(negatives.len(), 2);
    for n in negatives {
        let l = WriterList::from_bytes(&hx(&n["wire"])).expect("it parses");
        assert_eq!(
            l.standing(&certs, &w.tag, 16).unwrap_err(),
            D1Error::BadSignature,
            "{}: {}",
            n["name"],
            n["why"]
        );
    }
}

#[test]
fn a_steward_key_of_small_order_cannot_be_certified_so_no_list_can_be_signed_under_it() {
    // The list check uses the key a certificate carries; a certificate for a small-order key does not verify.
    let w = world();
    let identity = {
        let mut b = [0u8; 32];
        b[0] = 1;
        b
    };
    let seed = SigningKey::from_bytes(&[0x11; 32]);
    let seal = DeviceSealKey::from_bytes([3; 32]).public();
    let small_order_key = ed25519_dalek::VerifyingKey::from_bytes(&identity).unwrap();
    assert!(StewardCert::issue(&seed, &w.realm_id, 9, &small_order_key, &seal).is_err());
}

#[test]
fn what_the_certificate_facts_make_of_a_list() {
    let w = world();
    let l = WriterList::from_bytes(&hx(&w.v["lists"][1]["wire"])).unwrap();
    let mut certs = CertStore::new(w.root);

    // No certificate held: the signature cannot be checked yet. Kept, counts for nothing.
    assert_eq!(
        l.standing(&certs, &w.tag, 16).unwrap(),
        ListStanding::Pending
    );
    certs.add_certificate(&w.cert).unwrap();
    assert_eq!(l.standing(&certs, &w.tag, 16).unwrap(), ListStanding::Live);

    // Revoked: still verified, counts for nothing, and stays so.
    let rev = StewardCertRevocation::issue(
        &SigningKey::from_bytes(&a32(&w.v["realm_root_seed"])),
        &w.realm_id,
        5,
        6,
    );
    certs.apply_revocation(&rev).unwrap();
    assert_eq!(l.standing(&certs, &w.tag, 16).unwrap(), ListStanding::Void);

    // The same facts in the other order give the same answer: a revocation before the certificate is retained.
    let mut other = CertStore::new(w.root);
    other.apply_revocation(&rev).unwrap();
    assert_eq!(
        l.standing(&other, &w.tag, 16).unwrap(),
        ListStanding::Pending
    );
    other.add_certificate(&w.cert).unwrap();
    assert_eq!(l.standing(&other, &w.tag, 16).unwrap(), ListStanding::Void);
}

#[test]
fn two_certificates_with_one_serial_void_every_list_under_it() {
    let w = world();
    let l = WriterList::from_bytes(&hx(&w.v["lists"][1]["wire"])).unwrap();
    let mut certs = w.certs();
    let root_key = SigningKey::from_bytes(&a32(&w.v["realm_root_seed"]));
    let other_steward = SigningKey::from_bytes(&[0x77; 32]);
    let seal = DeviceSealKey::from_bytes([4; 32]).public();
    let clash = StewardCert::issue(
        &root_key,
        &w.realm_id,
        5,
        &other_steward.verifying_key(),
        &seal,
    )
    .unwrap();
    assert_eq!(
        certs.add_certificate(&clash).unwrap(),
        CertAdded::SerialFaulted
    );
    // Neither certificate counts, so the list counts for nothing, but it is still a list signed under one of them.
    assert_eq!(l.standing(&certs, &w.tag, 16).unwrap(), ListStanding::Void);
    // A list signed by the other holder of the serial is Void too, in the same way.
    let theirs = WriterList::issue(
        &StewardSigner::new(other_steward, clash).unwrap(),
        &w.realm_id,
        &w.tag,
        1,
        &[[1; 32]],
    )
    .unwrap();
    assert_eq!(
        theirs.standing(&certs, &w.tag, 16).unwrap(),
        ListStanding::Void
    );
}

#[test]
fn a_list_that_can_never_count_is_an_error() {
    let w = world();
    let certs = w.certs();
    let issue = |realm: &[u8; 32], tag: &PartitionTag, epoch: u64, n: usize| {
        let ws: Vec<[u8; 32]> = (0..n).map(|i| [i as u8 + 1; 32]).collect();
        WriterList::issue(&w.steward, realm, tag, epoch, &ws).unwrap()
    };
    // Another realm, another partition.
    assert!(matches!(
        issue(&[0xee; 32], &w.tag, 1, 1).standing(&certs, &w.tag, 16),
        Err(D1Error::InvalidWriterList(_))
    ));
    assert!(matches!(
        issue(&w.realm_id, &tag_of(&w.v, "other_tag"), 1, 1).standing(&certs, &w.tag, 16),
        Err(D1Error::InvalidWriterList(_))
    ));
    // More writers than this replica allows (a scaled limit), still fine at the format's own limit.
    let five = issue(&w.realm_id, &w.tag, 1, 5);
    assert!(matches!(
        five.standing(&certs, &w.tag, 4),
        Err(D1Error::InvalidWriterList(_))
    ));
    assert_eq!(
        five.standing(&certs, &w.tag, 16).unwrap(),
        ListStanding::Live
    );
    // A list in memory that breaks a rule.
    let mut bad = issue(&w.realm_id, &w.tag, 1, 3);
    bad.writers.swap(0, 1);
    assert!(bad.standing(&certs, &w.tag, 16).is_err());
    let mut bad = issue(&w.realm_id, &w.tag, 1, 1);
    bad.epoch = 0;
    assert!(bad.standing(&certs, &w.tag, 16).is_err());
    // A signature that does not verify under the certificate it names.
    let mut tampered = issue(&w.realm_id, &w.tag, 1, 1);
    tampered.signature[9] ^= 1;
    assert_eq!(
        tampered.standing(&certs, &w.tag, 16).unwrap_err(),
        D1Error::BadSignature
    );
    // Every signed field matters: change one after signing and the signature no longer verifies.
    let good = issue(&w.realm_id, &w.tag, 2, 2);
    let tweaks: [fn(&mut WriterList); 3] = [
        |l| l.epoch += 1,
        |l| l.writers[1][0] ^= 1,
        |l| {
            l.writers.pop();
        },
    ];
    for tweak in tweaks {
        let mut l = good.clone();
        tweak(&mut l);
        assert_eq!(
            l.standing(&certs, &w.tag, 16).unwrap_err(),
            D1Error::BadSignature
        );
    }
    // The serial is signed too; a changed one names a certificate nobody holds here, so the list waits.
    let mut l = good.clone();
    l.steward_cert_serial += 1;
    assert_eq!(
        l.standing(&certs, &w.tag, 16).unwrap(),
        ListStanding::Pending
    );
}
