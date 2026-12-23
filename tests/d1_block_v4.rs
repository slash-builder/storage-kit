//! D-1 block format 4: the size cap, the parser's bounds, refusal of every other version, and what a stored block shows.

mod common;

use common::{contains, state, Steward};
use storage_kit::d1::block::{BLOCK_VERSION, MAX_PLAINTEXT_LEN};
use storage_kit::d1::pad::{is_padded_len, padded_len, MAX_PADDED_LEN, MIN_PADDED_LEN};
use storage_kit::d1::*;

const MAGIC: &[u8] = b"benixos-d1-block-v4\0";
const TAG_LEN: usize = 16;
/// Bytes in front of the ciphertext length field: magic, version, tag, epoch, nonce.
const HEADER: usize = 20 + 1 + 16 + 8 + 24;

/// Canonical bytes of a block-shaped value with a ciphertext of `n` arbitrary bytes. It parses (parsing proves nothing
/// about authenticity) but never opens.
fn shaped(n: usize) -> Vec<u8> {
    let mut b = MAGIC.to_vec();
    b.push(4);
    b.extend_from_slice(&[0xab; 16]);
    b.extend_from_slice(&1u64.to_be_bytes());
    b.extend_from_slice(&[0xcd; 24]);
    b.extend_from_slice(&(n as u32).to_be_bytes());
    b.resize(b.len() + n, 0x5a);
    b.extend_from_slice(&[0xef; 24]);
    b.extend_from_slice(&[0x77; 48]);
    b
}

#[test]
fn a_plaintext_at_the_cap_seals_serialises_parses_and_opens() {
    assert_eq!(MAX_PLAINTEXT_LEN, 16 * 1024 * 1024 - 4);
    assert_eq!(MAX_PADDED_LEN, 16 * 1024 * 1024);
    assert_eq!(padded_len(MAX_PLAINTEXT_LEN).unwrap(), MAX_PADDED_LEN);

    let steward = Steward::new();
    let mut st = steward.private("person-a");
    let ring = steward.onboard(&mut st, "device-a");
    // Not all zeros, so a padding mix-up cannot hide.
    let plain: Vec<u8> = (0..MAX_PLAINTEXT_LEN).map(|i| (i % 251) as u8).collect();
    let block = st.seal(&steward.realm, &plain).unwrap();
    assert_eq!(block.ciphertext.len(), MAX_PADDED_LEN + TAG_LEN);

    let bytes = block.to_canonical_bytes();
    assert_eq!(bytes.len(), HEADER + 4 + MAX_PADDED_LEN + TAG_LEN + 24 + 48);
    let parsed = D1Block::from_canonical_bytes(&bytes).unwrap();
    assert_eq!(parsed, block);
    assert_eq!(parsed.content_hash(), block.content_hash());
    assert_eq!(&*ring.open(&parsed).unwrap(), &plain[..]);
    assert_eq!(
        &*parsed.open_with_realm(&steward.realm).unwrap(),
        &plain[..]
    );

    // One byte more is refused before any work is done.
    assert!(matches!(
        st.seal(&steward.realm, &vec![0u8; MAX_PLAINTEXT_LEN + 1]),
        Err(D1Error::TooLarge(_))
    ));
}

#[test]
fn the_parser_accepts_exactly_the_stored_ciphertext_sizes() {
    let (lo, hi) = (MIN_PADDED_LEN + TAG_LEN, MAX_PADDED_LEN + TAG_LEN);
    assert_eq!((lo, hi), (272, 16 * 1024 * 1024 + 16));
    // A stored ciphertext is one of the padded sizes plus the tag: the smallest, the largest and some in between.
    let sizes: Vec<usize> = [
        0,
        1,
        252,
        253,
        300,
        984,
        4092,
        4093,
        1 << 20,
        MAX_PLAINTEXT_LEN,
    ]
    .iter()
    .map(|&len| padded_len(len).unwrap() + TAG_LEN)
    .collect();
    assert_eq!((sizes[0], *sizes.last().unwrap()), (lo, hi));
    for &n in &sizes {
        assert!(D1Block::from_canonical_bytes(&shaped(n)).is_ok(), "{n}");
    }
    // Anything else is refused at parse time, even between the bounds, and without needing the key.
    for n in [lo + 1, lo + 15, 1000, 4096 + TAG_LEN + 1, hi - 1] {
        assert!(!is_padded_len(n - TAG_LEN));
        assert!(
            matches!(
                D1Block::from_canonical_bytes(&shaped(n)),
                Err(D1Error::MalformedBlock(m)) if m.contains("padded size")
            ),
            "{n}"
        );
    }
    for n in [0, 1, TAG_LEN, lo - 1, hi + 1, hi + 1000] {
        assert!(
            matches!(
                D1Block::from_canonical_bytes(&shaped(n)),
                Err(D1Error::MalformedBlock(_))
            ),
            "{n}"
        );
    }
    // Each bound is the one that refuses: a ciphertext one byte under the smallest is "too short" (not "not a padded
    // size"), and one over the largest is over the cap on the field (so it is never read, let alone sized).
    assert!(matches!(
        D1Block::from_canonical_bytes(&shaped(lo - 1)),
        Err(D1Error::MalformedBlock(m)) if m.contains("shorter than the smallest")
    ));
    for n in [hi + 1, hi + 1000] {
        assert!(
            matches!(
                D1Block::from_canonical_bytes(&shaped(n)),
                Err(D1Error::MalformedBlock(m)) if m.contains("exceeds cap")
            ),
            "{n}"
        );
    }
    // A length field far beyond the cap is refused without being believed.
    let mut huge = shaped(lo);
    huge[HEADER..HEADER + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(D1Block::from_canonical_bytes(&huge).is_err());
    // The tail is a fixed 24 + 48 bytes: anything shorter or longer is refused.
    let ok = shaped(lo);
    assert!(D1Block::from_canonical_bytes(&ok[..ok.len() - 1]).is_err());
    let mut longer = ok.clone();
    longer.push(0);
    assert!(D1Block::from_canonical_bytes(&longer).is_err());
    // Every truncation is an error, never a panic.
    for cut in 0..ok.len() {
        assert!(D1Block::from_canonical_bytes(&ok[..cut]).is_err(), "{cut}");
    }
}

#[test]
fn other_versions_are_refused() {
    let steward = Steward::new();
    let st = steward.private("person-a");
    let block = st.seal(&steward.realm, b"x").unwrap();
    let bytes = block.to_canonical_bytes();
    assert!(D1Block::from_canonical_bytes(&bytes).is_ok());
    assert_eq!(block.version, BLOCK_VERSION);

    // The magic of every other version number, over otherwise unchanged bytes.
    for old in *b"1235" {
        let mut v = bytes.clone();
        v[MAGIC.len() - 2] = old;
        assert!(
            matches!(D1Block::from_canonical_bytes(&v), Err(D1Error::MalformedBlock(m)) if m == "bad magic"),
            "magic v{}",
            old as char
        );
    }
    // The version byte: every value but 4.
    for version in (0..=255u8).filter(|&v| v != BLOCK_VERSION) {
        let mut v = bytes.clone();
        v[MAGIC.len()] = version;
        assert!(
            matches!(D1Block::from_canonical_bytes(&v), Err(D1Error::MalformedBlock(m)) if m.starts_with("unknown version")),
            "version {version}"
        );
    }
    // A value built with another version number is refused by `open` too, before any key is touched.
    for version in [0u8, 2, 3, 5] {
        let mut b = block.clone();
        b.version = version;
        let k = st.epoch_key(&steward.realm);
        assert!(matches!(b.open(&k), Err(D1Error::MalformedBlock(_))));
        assert!(D1Block::from_canonical_bytes(&b.to_canonical_bytes()).is_err());
    }

    // Byte strings in the layouts of other versions (the partition by name, per-device or single wraps) are refused on
    // the magic alone.
    let nonce = [1u8; 24];
    let ct = vec![9u8; 40];
    let mut v3 = b"benixos-d1-block-v3\0".to_vec();
    v3.push(3);
    v3.extend_from_slice(&(17u32).to_be_bytes());
    v3.extend_from_slice(b"person:person-a/private");
    v3.extend_from_slice(&1u64.to_be_bytes());
    v3.extend_from_slice(&nonce);
    v3.extend_from_slice(&(ct.len() as u32).to_be_bytes());
    v3.extend_from_slice(&ct);
    v3.extend_from_slice(&nonce);
    v3.extend_from_slice(&(48u32).to_be_bytes());
    v3.extend_from_slice(&[7u8; 48]);
    let mut v2 = v3.clone();
    v2[MAGIC.len() - 2] = b'2';
    v2[MAGIC.len()] = 2;
    for old in [&v3, &v2] {
        assert!(matches!(
            D1Block::from_canonical_bytes(old),
            Err(D1Error::MalformedBlock(m)) if m == "bad magic"
        ));
    }
    // The v4 magic and version byte in front of the v3 layout (a partition name where the tag goes) is not a block.
    let mut mixed = MAGIC.to_vec();
    mixed.push(4);
    mixed.extend_from_slice(&v3[MAGIC.len() + 1..]);
    assert!(D1Block::from_canonical_bytes(&mixed).is_err());
}

#[test]
fn a_stored_block_shows_only_a_tag_an_epoch_nonces_and_a_bucketed_size() {
    let steward = Steward::new();
    let mut st = steward.private("alice-wonderland");
    let _ring = steward.onboard(&mut st, "laptop-of-alice");
    let secret = b"correct horse battery staple";
    let block = st.seal(&steward.realm, secret).unwrap();
    let bytes = block.to_canonical_bytes();

    // Positive controls: the tag is in the stored bytes, and the scan really finds a needle that is there.
    assert!(contains(&bytes, st.tag().as_bytes()));
    assert!(contains(&bytes, MAGIC));
    for absent in [
        &b"alice-wonderland"[..],
        b"laptop-of-alice",
        b"person:",
        b"private",
        b"household",
        &secret[..],
        st.id().as_bytes(),
    ] {
        assert!(
            !contains(&bytes, absent),
            "{}",
            String::from_utf8_lossy(absent)
        );
    }
    // The tag is not the name and not derivable from it without the realm key.
    assert!(!contains(st.tag().as_bytes(), b"alice"));
    assert_ne!(
        derive_partition_tag(&KRealm::generate().unwrap(), st.kind()).unwrap(),
        *st.tag()
    );
    // The only field of the block that is not a constant, a tag, an epoch or random is the size, and it is a bucket.
    assert_eq!(block.ciphertext.len(), MIN_PADDED_LEN + TAG_LEN);
}

#[test]
fn stored_size_depends_only_on_the_bucket() {
    let steward = Steward::new();
    let st = state(
        &steward.realm,
        PartitionKind::household_shared("media").unwrap(),
    );
    let len_of = |n: usize| {
        st.seal(&steward.realm, &vec![3u8; n])
            .unwrap()
            .to_canonical_bytes()
            .len()
    };
    // Every length that pads to the same bucket stores the same number of bytes.
    let small = len_of(0);
    for n in [1, 17, 100, 251, 252] {
        assert_eq!(len_of(n), small, "{n}");
    }
    assert!(len_of(253) > small);
    assert_eq!(len_of(4093), len_of(4096));
    assert!(len_of(4093) > len_of(4092));
}

#[test]
fn epoch_zero_is_neither_sealed_nor_parsed() {
    let steward = Steward::new();
    let st = steward.private("person-a");
    let k = st.epoch_key(&steward.realm);
    assert!(matches!(
        D1Block::seal(st.tag(), 0, &k, b"x"),
        Err(D1Error::InvalidKey(_))
    ));
    // A block of epoch 1 parses; the same bytes with the epoch field zeroed do not.
    let good = st.seal(&steward.realm, b"x").unwrap().to_canonical_bytes();
    assert!(D1Block::from_canonical_bytes(&good).is_ok());
    let at = MAGIC.len() + 1 + 16;
    let mut zero = good.clone();
    zero[at..at + 8].copy_from_slice(&0u64.to_be_bytes());
    assert!(matches!(
        D1Block::from_canonical_bytes(&zero),
        Err(D1Error::MalformedBlock(m)) if m.contains("epoch 0")
    ));
    let mut two = good;
    two[at..at + 8].copy_from_slice(&2u64.to_be_bytes());
    assert!(D1Block::from_canonical_bytes(&two).is_ok());
}
