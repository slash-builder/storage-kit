//! Private AEAD + canonical-encoding helpers shared by the D-1 modules.

use super::error::{D1Error, D1Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};

pub(crate) const NONCE_LEN: usize = 24;
pub(crate) const TAG_LEN: usize = 16;

pub(crate) fn random_array<const N: usize>() -> D1Result<[u8; N]> {
    let mut out = [0u8; N];
    getrandom::getrandom(&mut out).map_err(|e| D1Error::Rng(e.to_string()))?;
    Ok(out)
}

/// Seal with a fresh random 24-byte nonce. Returns `(nonce, ciphertext || tag)`.
pub(crate) fn aead_seal(
    key: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
) -> D1Result<([u8; NONCE_LEN], Vec<u8>)> {
    let nonce = random_array::<NONCE_LEN>()?;
    let ct = aead_seal_with_nonce(key, &nonce, aad, plaintext)?;
    Ok((nonce, ct))
}

/// Seal under a caller-chosen nonce. Only for callers that draw the nonce themselves (the fixed-nonce known-answer tests);
/// a nonce must never repeat under one key.
pub(crate) fn aead_seal_with_nonce(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> D1Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(&Key::from(*key));
    cipher
        .encrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| D1Error::AeadAuthFailed)
}

pub(crate) fn aead_open(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> D1Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(&Key::from(*key));
    cipher
        .decrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| D1Error::AeadAuthFailed)
}

/// Append a `u32` big-endian length prefix and the bytes.
pub(crate) fn put_lp(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
}

/// Strict cursor over untrusted bytes. Every read is bounds-checked.
pub(crate) struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Reader { data }
    }

    pub(crate) fn take(&mut self, n: usize) -> D1Result<&'a [u8]> {
        if n > self.data.len() {
            return Err(D1Error::MalformedBlock("truncated".into()));
        }
        let (head, rest) = self.data.split_at(n);
        self.data = rest;
        Ok(head)
    }

    pub(crate) fn u8(&mut self) -> D1Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u16(&mut self) -> D1Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }

    pub(crate) fn u32(&mut self) -> D1Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }

    pub(crate) fn u64(&mut self) -> D1Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }

    pub(crate) fn array<const N: usize>(&mut self) -> D1Result<[u8; N]> {
        Ok(self.take(N)?.try_into().unwrap())
    }

    /// Length-prefixed bytes with a caller-supplied cap, checked *before* slicing.
    pub(crate) fn lp(&mut self, max: usize) -> D1Result<&'a [u8]> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(D1Error::MalformedBlock(format!(
                "field of {n} bytes exceeds cap {max}"
            )));
        }
        self.take(n)
    }

    pub(crate) fn finish(self) -> D1Result<()> {
        if self.data.is_empty() {
            Ok(())
        } else {
            Err(D1Error::MalformedBlock("trailing bytes".into()))
        }
    }
}

/// Whether the low 255 bits of `bytes` (little-endian; the top bit is ignored here) are below the field prime
/// `p = 2^255 - 19`. For an X25519 public key this is "`u` is canonical": a value `>= p` names the same field element as
/// `value - p`, so it is a second encoding of one key. (Ed25519 keys are checked by [`strict_verifying_key`].)
pub(crate) fn below_field_prime(bytes: &[u8; 32]) -> bool {
    // `value >= p` exactly when the top byte is 0x7f (ignoring the sign bit), bytes 1..31 are all 0xff and byte 0 is >= 0xed.
    let at_or_above_p =
        bytes[31] & 0x7f == 0x7f && bytes[1..31].iter().all(|&b| b == 0xff) && bytes[0] >= 0xed;
    !at_or_above_p
}

/// An Ed25519 public key that is safe to verify against: the 32 bytes are the canonical encoding of a point (RFC 8032
/// section 5.1.3: `y < p`, and no sign bit on a zero `x`) that the decoder accepts, and the point is not of small order.
/// Anything else is [`D1Error::InvalidKey`].
///
/// The canonical-form check is the curve library's own strict decoder, not a decode-and-re-encode round trip through
/// [`ed25519_dalek::VerifyingKey`], because [`ed25519_dalek::VerifyingKey::to_bytes`] returns the bytes it was *given*, not
/// a re-encoding of the point, so such a round trip would accept every encoding the decoder accepts.
pub(crate) fn strict_verifying_key(bytes: &[u8; 32]) -> D1Result<ed25519_dalek::VerifyingKey> {
    if curve25519_dalek::edwards::CompressedEdwardsY(*bytes)
        .decompress_rfc8032()
        .is_none()
    {
        return Err(D1Error::InvalidKey(
            "Ed25519 public key is not a canonical point encoding".into(),
        ));
    }
    let key = ed25519_dalek::VerifyingKey::from_bytes(bytes)
        .map_err(|_| D1Error::InvalidKey("not an Ed25519 public key".into()))?;
    if key.is_weak() {
        return Err(D1Error::InvalidKey(
            "Ed25519 public key has small order".into(),
        ));
    }
    Ok(key)
}

#[cfg(test)]
mod aead_tests {
    use super::*;

    /// The block AEAD's bytes, fixed: XChaCha20-Poly1305 of a known message under a known key, nonce and associated data (the
    /// example of draft-irtf-cfrg-xchacha, appendix A.3.1). The value is the same under every version of the
    /// `chacha20poly1305` crate that is used, so changing it is a format change.
    #[test]
    fn the_block_aead_is_xchacha20_poly1305_byte_for_byte() {
        let key: [u8; 32] = std::array::from_fn(|i| 0x80 + i as u8);
        let nonce: [u8; NONCE_LEN] = std::array::from_fn(|i| 0x40 + i as u8);
        let aad = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let plain = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let ct = aead_seal_with_nonce(&key, &nonce, &aad, plain).unwrap();
        assert_eq!(ct.len(), plain.len() + TAG_LEN);
        assert_eq!(hex::encode(&ct), "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52ec0875924c1c7987947deafd8780acf49");
        assert_eq!(aead_open(&key, &nonce, &aad, &ct).unwrap(), plain);
        // Any change of key, nonce, associated data or ciphertext is refused.
        let mut other = key;
        other[0] ^= 1;
        assert!(aead_open(&other, &nonce, &aad, &ct).is_err());
        let mut n2 = nonce;
        n2[23] ^= 1;
        assert!(aead_open(&key, &n2, &aad, &ct).is_err());
        assert!(aead_open(&key, &nonce, &aad[1..], &ct).is_err());
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert!(aead_open(&key, &nonce, &aad, &bad).is_err());
    }
}
