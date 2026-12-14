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
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| D1Error::AeadAuthFailed)?;
    Ok((nonce, ct))
}

pub(crate) fn aead_open(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> D1Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .decrypt(
            XNonce::from_slice(nonce),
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
