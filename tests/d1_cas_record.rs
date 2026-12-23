//! CAS record v2: exact bytes, hash, parse rules and strict signature checks.
//!
//! Needs the `test-support` feature: it builds records with `CasUpdate::sign`, which a device never calls (it signs only
//! through the outbox).
#![cfg(feature = "test-support")]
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

fn tag_of(v: &Value) -> PartitionTag {
    PartitionTag::from_bytes(hx(&v["tag"]).try_into().unwrap())
}

fn key_id_of(v: &Value) -> [u8; 16] {
    hx(&v["key_id"]).try_into().unwrap()
}

fn seed(v: &Value) -> SigningKey {
    SigningKey::from_bytes(&a32(v))
}

fn rebuilt(root: &Value, r: &Value) -> CasUpdate {
    let parents: Vec<[u8; 32]> = r["parents"].as_array().unwrap().iter().map(a32).collect();
    CasUpdate::sign(
        &seed(&r["writer_seed"]),
        &tag_of(root),
        key_id_of(root),
        r["rev"].as_u64().unwrap(),
        r["epoch"].as_u64().unwrap(),
        r["wseq"].as_u64().unwrap(),
        &parents,
        a32(&r["target_block_hash"]),
    )
    .unwrap()
}

#[test]
fn the_golden_records_match_an_independent_construction_byte_for_byte() {
    let root = vectors();
    let mut sizes = Vec::new();
    for r in root["records"].as_array().unwrap() {
        let u = rebuilt(&root, r);
        assert_eq!(hex::encode(u.signing_bytes()), r["signed"], "{}", r["name"]);
        assert_eq!(hex::encode(u.to_bytes()), r["wire"], "{}", r["name"]);
        assert_eq!(
            hex::encode(u.record_hash()),
            r["record_hash"],
            "{}",
            r["name"]
        );
        assert_eq!(hex::encode(u.writer_pub), r["writer_pub"]);
        assert_eq!(hex::encode(u.signature), r["sig"]);
        // The wire form parses back to the same record, and verifies.
        let parsed = CasUpdate::from_bytes(&hx(&r["wire"])).unwrap();
        assert_eq!(parsed, u);
        parsed.verify().unwrap();
        sizes.push(u.to_bytes().len());
    }
    // 185 + 32 n: a root, a root, a merge of two and a merge of sixteen.
    assert_eq!(sizes, [185, 185, 185 + 64, 185 + 512]);
    assert_eq!(CAS_RECORD_MIN_LEN, 185);
    assert_eq!(CAS_RECORD_MAX_LEN, 697);
    assert_eq!(MAX_PARENTS, 16);
}

#[test]
fn the_signing_domain_and_the_hash_domain_differ_and_the_hash_covers_the_signature() {
    let root = vectors();
    let r = &root["records"][2];
    let u = rebuilt(&root, r);
    // The signed bytes are the domain followed by the wire form without its signature.
    let signed = u.signing_bytes();
    assert!(signed.starts_with(b"benixos-d1 v4 cas record\0"));
    assert_eq!(&signed[25..], &u.to_bytes()[..u.to_bytes().len() - 64]);
    // The hash is a plain BLAKE3 under its own domain over the whole wire form.
    let mut h = blake3::Hasher::new();
    h.update(b"benixos-d1 v4 cas record hash\0");
    h.update(&u.to_bytes());
    assert_eq!(u.record_hash(), *h.finalize().as_bytes());
    assert_ne!(
        u.record_hash(),
        *blake3::hash(&u.to_bytes()).as_bytes(),
        "not an unkeyed hash of the wire"
    );
    assert_ne!(
        u.record_hash(),
        *blake3::hash(&u.signing_bytes()).as_bytes()
    );
    // A different signature over the same content is a different record.
    let mut other = u.clone();
    other.signature[0] ^= 1;
    assert_ne!(other.record_hash(), u.record_hash());
}

#[test]
fn every_signed_field_is_covered_by_the_signature() {
    let root = vectors();
    let u = rebuilt(&root, &root["records"][2]);
    u.verify().unwrap();
    let mut variants: Vec<(&str, CasUpdate)> = Vec::new();
    let mut v = u.clone();
    v.tag = PartitionTag::from_bytes([9; 16]);
    variants.push(("tag", v));
    let mut v = u.clone();
    v.key_id[0] ^= 1;
    variants.push(("key_id", v));
    let mut v = u.clone();
    v.rev += 1;
    variants.push(("rev", v));
    let mut v = u.clone();
    v.epoch += 1;
    variants.push(("epoch", v));
    let mut v = u.clone();
    v.wseq += 1;
    variants.push(("wseq", v));
    let mut v = u.clone();
    v.parents[0][0] ^= 1;
    variants.push(("parent", v));
    let mut v = u.clone();
    v.parents.pop();
    variants.push(("parent count", v));
    let mut v = u.clone();
    v.target_block_hash[0] ^= 1;
    variants.push(("target", v));
    let mut v = u.clone();
    v.writer_pub[0] ^= 1;
    variants.push(("writer", v));
    let mut v = u.clone();
    v.signature[40] ^= 1;
    variants.push(("signature", v));
    for (what, v) in variants {
        assert_eq!(v.verify().unwrap_err(), D1Error::BadSignature, "{what}");
    }
}

#[test]
fn a_record_that_breaks_a_parse_rule_is_refused_whatever_its_signature() {
    let root = vectors();
    let negatives = root["record_parse_negatives"].as_array().unwrap();
    assert!(negatives.len() >= 12);
    for n in negatives {
        let wire = hx(&n["wire"]);
        assert!(
            matches!(
                CasUpdate::from_bytes(&wire),
                Err(D1Error::MalformedRecord(_))
            ),
            "{}: {}",
            n["name"],
            n["why"]
        );
    }
    // Positive controls: the same shapes that do parse.
    let ok = &root["records"][3];
    assert_eq!(
        CasUpdate::from_bytes(&hx(&ok["wire"]))
            .unwrap()
            .parents
            .len(),
        16
    );
}

#[test]
fn building_a_record_applies_the_same_rules() {
    let root = vectors();
    let s = seed(&root["records"][0]["writer_seed"]);
    let (tag, kid) = (tag_of(&root), key_id_of(&root));
    let sign = |rev, epoch, wseq, parents: &[[u8; 32]]| {
        CasUpdate::sign(&s, &tag, kid, rev, epoch, wseq, parents, [7; 32])
    };
    let p: Vec<[u8; 32]> = (0u8..17).map(|i| [i + 1; 32]).collect();
    assert!(sign(1, 1, 1, &[]).is_ok());
    assert!(sign(2, 1, 2, &p[..16]).is_ok());
    assert!(sign(2, 1, 2, &p[..17]).is_err(), "17 parents");
    assert!(sign(2, 1, 2, &[p[1], p[0]]).is_err(), "not ascending");
    assert!(sign(2, 1, 2, &[p[0], p[0]]).is_err(), "duplicate");
    assert!(sign(1, 0, 1, &[]).is_err(), "epoch 0");
    assert!(sign(1, 1, 0, &[]).is_err(), "wseq 0");
    assert!(sign(0, 1, 1, &p[..1]).is_err(), "rev 0");
    assert!(sign(2, 1, 1, &[]).is_err(), "a root has rev 1");
    assert!(sign(1, 1, 2, &[]).is_err(), "a root has wseq 1");
    // The largest values parse and round trip (the head rule refuses the ones it cannot add one to).
    let big = sign(u64::MAX, u64::MAX, u64::MAX, &p[..1]).unwrap();
    assert_eq!(CasUpdate::from_bytes(&big.to_bytes()).unwrap(), big);
    // A record in memory that breaks a rule cannot be turned into bytes that parse.
    let mut bad = sign(2, 1, 2, &p[..16]).unwrap();
    bad.parents = p.clone();
    assert!(CasUpdate::from_bytes(&bad.to_bytes()).is_err());
    assert!(bad.validate().is_err());
}

#[test]
fn verification_is_strict_a_non_canonical_s_and_small_order_points_are_refused() {
    let root = vectors();
    let records: Vec<&Value> = root["strict_negatives"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| n["object"] == "record")
        .collect();
    assert_eq!(records.len(), 3);
    for n in records {
        let u = CasUpdate::from_bytes(&hx(&n["wire"])).expect("it parses");
        assert_eq!(
            u.verify().unwrap_err(),
            D1Error::BadSignature,
            "{}: {}",
            n["name"],
            n["why"]
        );
    }
}

#[test]
fn the_tie_break_is_the_order_of_the_hash_as_raw_bytes() {
    let root = vectors();
    let pair = root["tie_break_pair"].as_array().unwrap();
    let load = |v: &Value| CasUpdate::from_bytes(&hx(&v["wire"])).unwrap();
    let (lo, hi) = (load(&pair[0]), load(&pair[1]));
    for (u, v) in [(&lo, &pair[0]), (&hi, &pair[1])] {
        u.verify().unwrap();
        assert_eq!(hex::encode(u.record_hash()), v["record_hash"]);
    }
    let (hl, hh) = (lo.record_hash(), hi.record_hash());
    // As [u8; 32] with `Ord` the "lower_hash" record is lower...
    assert!(hl < hh);
    // ...they share their first three bytes, so a comparison of a prefix cannot order them...
    assert_eq!(hl[..3], hh[..3]);
    // ...and read as little-endian integers (or from the last byte) they come out the other way round.
    let le = |h: &[u8; 32]| {
        let mut r = *h;
        r.reverse();
        r
    };
    assert!(le(&hl) > le(&hh));
    // As hexadecimal text, sorted as text, they are in the raw order (lower-case hex, equal length).
    assert!(hex::encode(hl) < hex::encode(hh));
}

#[test]
fn a_record_names_neither_a_partition_nor_a_writer_by_name() {
    let root = vectors();
    for r in root["records"].as_array().unwrap() {
        let wire = hx(&r["wire"]);
        // Positive control: the opaque tag is in the bytes.
        assert!(wire.windows(16).any(|w| w == tag_of(&root).as_bytes()));
        // Fixed width, no length prefixes: the size is a function of the parent count alone.
        assert_eq!(
            wire.len(),
            185 + 32 * r["parents"].as_array().unwrap().len()
        );
    }
}
