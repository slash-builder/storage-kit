//! Padmé padding for plaintext blocks: the stored length reveals the size bucket, not the exact length.
//!
//! A padded buffer is `u32be(len) || plaintext || zeros`, and its total size is
//! [`padded_len`]`(len) = max(256, padme(4 + len))`, where Padmé rounds a length `L` up so that only the top
//! `1 + log2(log2 L)` significant bits of the result can be non-zero:
//!
//! ```text
//! E       = floor(log2 L)
//! S       = floor(log2 E) + 1
//! mask    = 2^(E - S) - 1
//! padme(L) = (L + mask) & !mask
//! ```
//!
//! Consequences: every plaintext of up to 252 bytes pads to the same 256 bytes; the rounding adds at most about 12%
//! (about 6% once the 256-byte minimum no longer dominates); and there are only 385 distinct padded sizes between an
//! empty plaintext and [`MAX_PLAINTEXT_LEN`]. Padding hides the exact length of one
//! block. It does not hide how many blocks there are, when they were written, or how a large object was split.
//!
//! ## Canonical form
//! [`unpad`] accepts exactly the bytes [`pad`] can produce: the total size is the bucket for the length field, the length
//! field is within the plaintext cap and within the buffer, and every padding byte is zero. Anything else is refused, so
//! `pad(unpad(x)) == x` whenever `unpad(x)` succeeds, and a plaintext has one padded form.

use super::block::MAX_PLAINTEXT_LEN;
use super::error::{D1Error, D1Result};
use zeroize::Zeroizing;

/// Bytes of the big-endian length field in front of the plaintext.
pub const LEN_PREFIX: usize = 4;
/// The smallest padded size: every plaintext of up to `MIN_PADDED_LEN - LEN_PREFIX` bytes pads to exactly this.
pub const MIN_PADDED_LEN: usize = 256;
/// The padded size of a [`MAX_PLAINTEXT_LEN`]-byte plaintext, the largest [`pad`]
/// produces.
pub const MAX_PADDED_LEN: usize = bucket(MAX_PLAINTEXT_LEN);

/// Padmé of `l`. `l` must be small enough that `l + l/8` does not overflow (every caller passes at most
/// `MAX_PLAINTEXT_LEN + LEN_PREFIX`).
const fn padme(l: usize) -> usize {
    if l < 4 {
        return l; // nothing to round: the mask below would be empty
    }
    let e = l.ilog2();
    let s = e.ilog2() + 1;
    let mask = (1usize << (e - s)) - 1;
    (l + mask) & !mask
}

/// The padded size for a plaintext of `len` bytes (unchecked against the cap; see [`padded_len`]).
const fn bucket(len: usize) -> usize {
    let p = padme(len + LEN_PREFIX);
    if p < MIN_PADDED_LEN {
        MIN_PADDED_LEN
    } else {
        p
    }
}

/// The size [`pad`] gives a plaintext of `len` bytes. `len` above [`MAX_PLAINTEXT_LEN`] is [`D1Error::TooLarge`].
pub fn padded_len(len: usize) -> D1Result<usize> {
    if len > MAX_PLAINTEXT_LEN {
        return Err(D1Error::TooLarge(format!("{len} byte plaintext")));
    }
    Ok(bucket(len))
}

/// Whether `len` is one of the padded sizes: the size [`pad`] gives some plaintext of at most [`MAX_PLAINTEXT_LEN`] bytes.
/// A padded size is a fixed point of the bucket function (Padmé never shrinks and is idempotent), so this is one
/// evaluation, not a search.
pub fn is_padded_len(len: usize) -> bool {
    (MIN_PADDED_LEN..=MAX_PADDED_LEN).contains(&len) && bucket(len - LEN_PREFIX) == len
}

/// `u32be(len) || plaintext || zeros`, [`padded_len`]`(len)` bytes long.
pub fn pad(plaintext: &[u8]) -> D1Result<Zeroizing<Vec<u8>>> {
    let total = padded_len(plaintext.len())?;
    let mut out = Zeroizing::new(Vec::with_capacity(total));
    // `len <= MAX_PLAINTEXT_LEN` (16 MiB - 4), so it fits the `u32` field.
    out.extend_from_slice(&(plaintext.len() as u32).to_be_bytes());
    out.extend_from_slice(plaintext);
    out.resize(total, 0);
    Ok(out)
}

/// Whether every byte of `bytes` is zero (compared in blocks, which is much faster than a byte loop in a debug build).
fn is_zero(bytes: &[u8]) -> bool {
    const ZEROS: [u8; 256] = [0; 256];
    bytes.chunks(ZEROS.len()).all(|c| c == &ZEROS[..c.len()])
}

fn bad(why: &str) -> D1Error {
    D1Error::MalformedBlock(format!("padding: {why}"))
}

/// The plaintext inside a buffer made by [`pad`], refusing every other byte string (see the module docs).
pub fn unpad(padded: &[u8]) -> D1Result<Zeroizing<Vec<u8>>> {
    if padded.len() < MIN_PADDED_LEN {
        return Err(bad("shorter than the minimum size"));
    }
    let (head, rest) = padded.split_at(LEN_PREFIX);
    let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
    if len > MAX_PLAINTEXT_LEN {
        return Err(bad("length field above the plaintext cap"));
    }
    if bucket(len) != padded.len() {
        return Err(bad("size is not the bucket for the length field"));
    }
    // The bucket for `len` holds at least `len + LEN_PREFIX` bytes, so the plaintext is within the buffer.
    let (plaintext, zeros) = rest.split_at(len);
    if !is_zero(zeros) {
        return Err(bad("non-zero padding byte"));
    }
    Ok(Zeroizing::new(plaintext.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padme_matches_the_definition() {
        // Worked by hand from the formula in the module docs.
        let cases = [
            (0, 0),
            (1, 1),
            (2, 2),
            (3, 3),
            (4, 4),
            (7, 7),
            (8, 8),
            (9, 10),
            (15, 16),
            (17, 18),
            (129, 144),
            (257, 272),
            (4097, 4352),
            (1 << 20, 1 << 20),
            ((1 << 20) + 5, 1_081_344),
        ];
        for (l, want) in cases {
            assert_eq!(padme(l), want, "padme({l})");
        }
    }

    #[test]
    fn padme_never_shrinks_and_is_idempotent() {
        for l in 0..200_000usize {
            let p = padme(l);
            assert!(p >= l);
            assert_eq!(padme(p), p, "padme is not idempotent at {l}");
        }
    }

    #[test]
    fn padme_overhead_is_below_twelve_percent() {
        for l in 2..2_000_000usize {
            assert!((padme(l) - l) * 100 <= l * 12, "padme({l}) = {}", padme(l));
        }
    }

    #[test]
    fn the_cap_constants_agree() {
        assert_eq!(MAX_PADDED_LEN, 16 * 1024 * 1024);
        assert_eq!(padded_len(MAX_PLAINTEXT_LEN).unwrap(), MAX_PADDED_LEN);
        assert_eq!(bucket(0), MIN_PADDED_LEN);
        assert_eq!(bucket(MIN_PADDED_LEN - LEN_PREFIX), MIN_PADDED_LEN);
        assert_eq!(bucket(MIN_PADDED_LEN - LEN_PREFIX + 1), 272);
    }
}
