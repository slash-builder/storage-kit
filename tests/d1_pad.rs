//! Padmé padding: bucket table, round trips, overhead bound, strict canonical form, and a randomised pass over inputs
//! that are not valid padding. Standard library only.

use storage_kit::d1::block::MAX_PLAINTEXT_LEN;
use storage_kit::d1::pad::{
    is_padded_len, pad, padded_len, unpad, LEN_PREFIX, MAX_PADDED_LEN, MIN_PADDED_LEN,
};
use storage_kit::d1::D1Error;

/// xorshift64*: a fixed-seed generator so a failure reproduces.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn is_malformed(e: D1Error) -> bool {
    matches!(e, D1Error::MalformedBlock(m) if m.starts_with("padding: "))
}

// Plaintext length -> padded length, worked by hand from the formula (an independent program also checked the table).
const TABLE: [(usize, usize); 22] = [
    (0, 256),
    (1, 256),
    (100, 256),
    (251, 256),
    (252, 256),
    (253, 272),
    (256, 272),
    (300, 304),
    (500, 512),
    (508, 512),
    (509, 544),
    (1000, 1024),
    (4092, 4096),
    (4093, 4352),
    (4096, 4352),
    (4097, 4352),
    (65_536, 67_584),
    (1 << 20, 1_081_344),
    ((1 << 20) + 1, 1_081_344),
    ((1 << 24) - 4, 1 << 24),
    (MAX_PLAINTEXT_LEN, MAX_PADDED_LEN),
    (2, 256),
];

#[test]
fn the_bucket_table_is_pinned() {
    for (len, want) in TABLE {
        assert_eq!(padded_len(len).unwrap(), want, "len {len}");
    }
    assert_eq!(MIN_PADDED_LEN, 256);
    assert_eq!(LEN_PREFIX, 4);
    assert_eq!(MAX_PADDED_LEN, 1 << 24);
    assert_eq!(MAX_PLAINTEXT_LEN, (1 << 24) - 4);
}

/// Every padded size from the empty plaintext to the cap, found by stepping past the end of each bucket.
fn all_buckets() -> Vec<usize> {
    let mut out = Vec::new();
    let mut len = 0usize;
    loop {
        let p = padded_len(len).unwrap();
        out.push(p);
        let fills = p - LEN_PREFIX;
        if fills >= MAX_PLAINTEXT_LEN {
            break;
        }
        // The last plaintext that fits this bucket pads to it; the next byte needs a larger one.
        assert_eq!(padded_len(fills).unwrap(), p);
        assert!(padded_len(fills + 1).unwrap() > p);
        len = fills + 1;
    }
    out
}

#[test]
fn is_padded_len_is_exactly_the_set_of_bucket_sizes() {
    let buckets = all_buckets();
    for w in buckets.windows(2) {
        // The bucket itself, and nothing strictly between it and the next one.
        assert!(is_padded_len(w[0]));
        for n in [w[0] + 1, (w[0] + w[1]) / 2, w[1] - 1] {
            if n != w[0] && n != w[1] {
                assert!(!is_padded_len(n), "{n}");
            }
        }
    }
    assert!(is_padded_len(*buckets.last().unwrap()));
    for n in [0, 1, 4, MIN_PADDED_LEN - 1, MAX_PADDED_LEN + 1, usize::MAX] {
        assert!(!is_padded_len(n), "{n}");
    }
    let mut rng = Rng(23);
    for _ in 0..200_000 {
        let n = rng.below(MAX_PADDED_LEN + 100);
        assert_eq!(is_padded_len(n), buckets.binary_search(&n).is_ok(), "{n}");
    }
}

#[test]
fn only_a_few_hundred_sizes_exist() {
    let buckets = all_buckets();
    assert_eq!(buckets.len(), 385);
    assert_eq!(buckets[0], 256);
    assert_eq!(*buckets.last().unwrap(), MAX_PADDED_LEN);
    assert!(buckets.windows(2).all(|w| w[0] < w[1]));
    // Every plaintext length lands in the smallest bucket that fits it (checked on random lengths over the whole range).
    let mut rng = Rng(11);
    for _ in 0..200_000 {
        let len = rng.below(MAX_PLAINTEXT_LEN + 1);
        let smallest = buckets.iter().find(|&&b| b - LEN_PREFIX >= len).unwrap();
        assert_eq!(padded_len(len).unwrap(), *smallest, "len {len}");
    }
}

#[test]
fn round_trips_for_every_length_up_to_a_few_thousand() {
    let mut rng = Rng(0x1234_5678_9abc_def1);
    for len in 0..=5000usize {
        let pt = rng.bytes(len);
        let padded = pad(&pt).unwrap();
        assert_eq!(padded.len(), padded_len(len).unwrap());
        assert!(padded.len() >= MIN_PADDED_LEN);
        assert_eq!(&padded[..4], &(len as u32).to_be_bytes());
        assert_eq!(&padded[4..4 + len], &pt[..]);
        assert!(padded[4 + len..].iter().all(|&b| b == 0));
        assert_eq!(&*unpad(&padded).unwrap(), &pt[..], "len {len}");
    }
}

#[test]
fn round_trips_at_every_bucket_boundary_and_the_cap() {
    let mut rng = Rng(7);
    // Both sides of every power of two and of every size in the table, plus the cap itself.
    let mut lens = vec![
        MAX_PLAINTEXT_LEN - 1,
        MAX_PLAINTEXT_LEN,
        (1 << 24) - 4,
        (1 << 24) - 3,
    ];
    for shift in 8..=21 {
        let p = 1usize << shift;
        lens.extend(
            [p - 5, p - 4, p - 3, p - 1, p, p + 1, p + 5].map(|n| n.min(MAX_PLAINTEXT_LEN)),
        );
    }
    for (len, padded) in TABLE.into_iter().filter(|&(len, _)| len <= 1 << 21) {
        lens.extend([
            len,
            padded.saturating_sub(5),
            padded.saturating_sub(4),
            padded - 3,
        ]);
    }
    for len in lens {
        let len = len.min(MAX_PLAINTEXT_LEN);
        // Random bytes up to 64 KiB; a fixed non-zero fill beyond that, which keeps a debug build fast.
        let pt = if len <= 65_536 {
            rng.bytes(len)
        } else {
            vec![0xa5; len]
        };
        let padded = pad(&pt).unwrap();
        assert_eq!(padded.len(), padded_len(len).unwrap(), "len {len}");
        assert_eq!(&*unpad(&padded).unwrap(), &pt[..], "len {len}");
        // The largest plaintext that fits a bucket fills it exactly; one more byte moves to the next bucket.
        let fills = padded.len() - LEN_PREFIX;
        if fills <= MAX_PLAINTEXT_LEN {
            assert_eq!(padded_len(fills).unwrap(), padded.len());
        }
        if fills < MAX_PLAINTEXT_LEN {
            assert!(padded_len(fills + 1).unwrap() > padded.len());
        }
    }
}

#[test]
fn the_cap_is_exact() {
    assert!(padded_len(MAX_PLAINTEXT_LEN).is_ok());
    // The cap is the largest plaintext whose length field and bytes fill exactly 16 MiB.
    assert_eq!(padded_len(MAX_PLAINTEXT_LEN).unwrap(), 1 << 24);
    for len in [MAX_PLAINTEXT_LEN + 1, (1 << 24) - 3, 1 << 24, usize::MAX] {
        assert!(matches!(padded_len(len), Err(D1Error::TooLarge(_))));
    }
    assert!(matches!(
        pad(&vec![0u8; MAX_PLAINTEXT_LEN + 1]),
        Err(D1Error::TooLarge(_))
    ));
    assert!(pad(&vec![1u8; MAX_PLAINTEXT_LEN]).is_ok());
}

#[test]
fn the_bucket_function_is_monotone_idempotent_and_bounded() {
    let mut prev = 0;
    for len in 0..=2_000_000usize {
        let p = padded_len(len).unwrap();
        assert!(p >= prev, "not monotone at {len}");
        assert!(p >= len + LEN_PREFIX && p >= MIN_PADDED_LEN);
        // A padded size is itself a bucket: the largest plaintext that fits it pads to it, so re-bucketing is a no-op.
        assert_eq!(padded_len(p - LEN_PREFIX).unwrap(), p, "len {len}");
        // About 12% over the unpadded size at worst (once past the 256-byte floor, about 6%).
        let unpadded = len + LEN_PREFIX;
        if unpadded >= MIN_PADDED_LEN {
            assert!((p - unpadded) * 16 <= unpadded, "len {len}: {p}");
        }
        assert!(
            (p - unpadded) * 100 <= unpadded * 12 || p == MIN_PADDED_LEN,
            "len {len}"
        );
        prev = p;
    }
}

fn valid(len: usize) -> Vec<u8> {
    let mut rng = Rng(len as u64 + 99);
    pad(&rng.bytes(len)).unwrap().to_vec()
}

#[test]
fn non_zero_padding_is_refused_at_every_position() {
    for len in [0usize, 1, 100, 252, 253, 600] {
        let good = valid(len);
        assert!(unpad(&good).is_ok());
        for i in LEN_PREFIX + len..good.len() {
            for bit in [0u8, 3, 7] {
                let mut bad = good.clone();
                bad[i] ^= 1 << bit;
                assert!(is_malformed(unpad(&bad).unwrap_err()), "len {len} byte {i}");
            }
        }
    }
}

#[test]
fn non_zero_padding_is_refused_deep_in_a_large_pad_region() {
    // 70,000 bytes of plaintext pads to a bucket with several KiB of padding: check bytes in the first and later blocks.
    let len = 70_000;
    let good = valid(len);
    let pad_start = LEN_PREFIX + len;
    let pad_len = good.len() - pad_start;
    assert!(pad_len > 1024, "{pad_len}");
    for offset in [
        0,
        1,
        255,
        256,
        257,
        511,
        512,
        1000,
        pad_len / 2,
        pad_len - 1,
    ] {
        let mut bad = good.clone();
        bad[pad_start + offset] = 1;
        assert!(is_malformed(unpad(&bad).unwrap_err()), "offset {offset}");
    }
    assert!(unpad(&good).is_ok());
}

#[test]
fn wrong_length_padding_is_refused() {
    for len in [0usize, 1, 100, 252, 253, 600, 5000] {
        let good = valid(len);
        // One zero too many, and many too many.
        for extra in [1usize, 15, 16, 300] {
            let mut longer = good.clone();
            longer.resize(good.len() + extra, 0);
            assert!(
                is_malformed(unpad(&longer).unwrap_err()),
                "len {len} +{extra}"
            );
        }
        // One byte short, and a whole bucket short.
        assert!(is_malformed(unpad(&good[..good.len() - 1]).unwrap_err()));
        if good.len() > MIN_PADDED_LEN {
            let mut shorter = good.clone();
            shorter.truncate(MIN_PADDED_LEN.max(good.len() - 16));
            assert!(is_malformed(unpad(&shorter).unwrap_err()), "len {len}");
        }
    }
    // A 257-byte buffer holding a 10-byte plaintext is not the canonical 256.
    let mut odd = valid(10);
    odd.push(0);
    assert!(is_malformed(unpad(&odd).unwrap_err()));
}

#[test]
fn bad_length_fields_and_sizes_are_refused() {
    let set_len = |buf: &mut Vec<u8>, n: u32| buf[..4].copy_from_slice(&n.to_be_bytes());
    for n in [
        u32::MAX,
        MAX_PLAINTEXT_LEN as u32 + 1,
        (MIN_PADDED_LEN - LEN_PREFIX + 1) as u32, // one beyond the buffer
        10_000,
    ] {
        let mut buf = valid(10);
        set_len(&mut buf, n);
        assert!(is_malformed(unpad(&buf).unwrap_err()), "length field {n}");
    }
    // A length field for a different bucket than the buffer's size.
    let mut buf = valid(10);
    set_len(&mut buf, 253);
    assert!(is_malformed(unpad(&buf).unwrap_err()));
    // Too short to hold even a header, and every size below the minimum.
    for n in [0usize, 1, 3, 4, 100, MIN_PADDED_LEN - 1] {
        assert!(is_malformed(unpad(&vec![0u8; n]).unwrap_err()), "size {n}");
    }
    // All zeros at the minimum size is the empty plaintext, and is the one canonical form of it.
    assert_eq!(unpad(&vec![0u8; MIN_PADDED_LEN]).unwrap().len(), 0);
    assert_eq!(&*pad(&[]).unwrap(), &vec![0u8; MIN_PADDED_LEN][..]);
    // Above the maximum size, with several length fields.
    for n in [0u32, 1, MAX_PLAINTEXT_LEN as u32] {
        let mut huge = vec![0u8; MAX_PADDED_LEN + 1];
        huge[..4].copy_from_slice(&n.to_be_bytes());
        assert!(is_malformed(unpad(&huge).unwrap_err()), "length field {n}");
    }
    // A length field over the cap in a buffer of exactly the maximum size: the size is the right bucket for that length,
    // but a plaintext that long could never have been padded.
    for n in [
        MAX_PLAINTEXT_LEN as u32 + 1,
        MAX_PLAINTEXT_LEN as u32 + 1000,
    ] {
        let mut over = vec![0u8; MAX_PADDED_LEN];
        over[..4].copy_from_slice(&n.to_be_bytes());
        assert!(is_malformed(unpad(&over).unwrap_err()), "length field {n}");
    }
    // The maximum plaintext is accepted at exactly the maximum size.
    let max = pad(&vec![9u8; MAX_PLAINTEXT_LEN]).unwrap();
    assert_eq!(max.len(), MAX_PADDED_LEN);
    assert_eq!(unpad(&max).unwrap().len(), MAX_PLAINTEXT_LEN);
}

/// The invariant behind "canonical": if `unpad` accepts a buffer, `pad` reproduces that buffer exactly.
fn check_canonical(buf: &[u8]) -> bool {
    match unpad(buf) {
        Ok(pt) => {
            assert_eq!(&**pad(&pt).unwrap(), buf, "accepted a non-canonical buffer");
            true
        }
        Err(e) => {
            assert!(is_malformed(e));
            false
        }
    }
}

#[test]
fn fuzz_random_inputs_never_panic_and_accepted_ones_are_canonical() {
    let mut rng = Rng(0xdead_beef_cafe_f00d);
    let mut accepted = 0;
    for round in 0..60_000usize {
        let buf = match round % 6 {
            // Pure noise of arbitrary length.
            0 => {
                let n = rng.below(3000);
                rng.bytes(n)
            }
            // Noise at a legal size with a legal header: nearly always has non-zero padding.
            1 => {
                let len = rng.below(1500);
                let mut b = valid(len);
                for byte in &mut b[LEN_PREFIX + len..] {
                    *byte = rng.next() as u8;
                }
                b
            }
            // A valid buffer with a few random byte changes.
            2 => {
                let mut b = valid(rng.below(1500));
                for _ in 0..1 + rng.below(3) {
                    let i = rng.below(b.len());
                    b[i] = rng.next() as u8;
                }
                b
            }
            // A valid buffer cut or extended.
            3 => {
                let mut b = valid(rng.below(1500));
                if rng.below(2) == 0 {
                    b.truncate(rng.below(b.len() + 1));
                } else {
                    let extra = rng.below(40);
                    b.resize(b.len() + extra, 0);
                }
                b
            }
            // A valid buffer with a rewritten length field.
            4 => {
                let mut b = valid(rng.below(1500));
                let n = match rng.below(3) {
                    0 => rng.next() as u32,
                    1 => rng.below(1600) as u32,
                    _ => u32::MAX - rng.below(4) as u32,
                };
                b[..4].copy_from_slice(&n.to_be_bytes());
                b
            }
            // A buffer of zeros of arbitrary size with a random small length field.
            _ => {
                let mut b = vec![0u8; rng.below(2000)];
                if b.len() >= 4 {
                    let n = rng.below(300) as u32;
                    b[..4].copy_from_slice(&n.to_be_bytes());
                }
                b
            }
        };
        if check_canonical(&buf) {
            accepted += 1;
        }
    }
    // The generator must reach both outcomes, or the test is not testing anything.
    assert!(accepted > 1000, "only {accepted} accepted");
    assert!(accepted < 60_000 - 10_000);
}

#[test]
fn fuzz_every_length_round_trips_through_random_plaintext_and_back_to_the_same_bytes() {
    let mut rng = Rng(42);
    for _ in 0..800 {
        let len = rng.below(20_000);
        let pt = rng.bytes(len);
        let padded = pad(&pt).unwrap();
        let back = unpad(&padded).unwrap();
        assert_eq!(&*back, &pt[..]);
        assert_eq!(&**pad(&back).unwrap(), &**padded);
    }
}
