//! The D-1 encrypted block (format version 4): an XChaCha20-Poly1305 envelope over one padded plaintext.
//!
//! ```text
//! magic "benixos-d1-block-v4\0" || version(1) = 4 || tag(16) || u64be(epoch) || nonce(24) || lp(ciphertext)
//!                               || dek_wrap_nonce(24) || dek_wrap(48)
//! ```
//!
//! * The block names its partition by the opaque 16-byte [`PartitionTag`], never by name, and carries no device id,
//!   secret name or writer. The only per-block facts in the clear are the tag, the epoch, the nonces and a size.
//! * Payload: `AEAD(K_dek, nonce, pad(plaintext), aad = "payload" || version || tag || u64be(epoch))`, random 24-byte
//!   nonce. The plaintext is padded with [`super::pad`] first, so the stored length reveals a size bucket and not the exact
//!   length. [`super::pad::unpad`] runs only **after** the AEAD check has passed, so a caller who cannot decrypt learns
//!   nothing about the padding.
//! * One key wrap carries `K_dek`: `AEAD(W, dek_wrap_nonce, K_dek, aad = "dek-wrap" || version || tag || u64be(epoch))`
//!   where `W` is derived from `K_epoch` alone ([`super::keys::derive_realm_wrap_key`]). **Whoever holds
//!   `K_epoch(tag, epoch)` opens the block** ([`D1Block::open`]), and the realm holder, who can derive any `K_epoch`,
//!   opens every block with nothing else ([`D1Block::open_with_realm`], disaster recovery). There are no per-device wrapped
//!   keys: access is decided by which epoch keys the steward granted a device (see [`super::grant`]).
//! * Neither the wrapped key nor the payload can be moved to another partition or epoch, because the version, tag and
//!   epoch are bound into both AADs and `K_epoch` is per tag and epoch.
//! * Only version 4 is read. Any other magic or version byte is refused outright.
//! * The block's address is `blake3(canonical bytes)` (a hash of the ciphertext). Canonical bytes are
//!   deterministic and the parser rejects anything oversized, malformed or with trailing bytes.

use super::crypto::{
    aead_open, aead_seal_with_nonce, put_lp, random_array, Reader, NONCE_LEN, TAG_LEN,
};
use super::error::{D1Error, D1Result};
use super::keys::{derive_epoch_key_for_tag, derive_realm_wrap_key, KDek, KEpoch, KRealm};
use super::keys::{PartitionTag, PARTITION_TAG_LEN};
use super::pad::{self, LEN_PREFIX, MAX_PADDED_LEN, MIN_PADDED_LEN};
use zeroize::{Zeroize, Zeroizing};

/// Version 4: opaque partition tag, padded plaintext, one key wrap opened by `K_epoch`.
pub const BLOCK_VERSION: u8 = 4;
/// The largest plaintext a block carries: `16 MiB - 4`, so that `u32be(len) || plaintext` fills exactly 16 MiB and the
/// padded size is exactly 16 MiB ([`pad::MAX_PADDED_LEN`]).
pub const MAX_PLAINTEXT_LEN: usize = 16 * 1024 * 1024 - LEN_PREFIX;
/// Upper bound on the devices a partition roster may enrol (and so on the grants one rotation emits).
pub const MAX_DEVICES: usize = 64;
pub const MAX_PARTITION_LEN: usize = 128;
pub const MAX_DEVICE_ID_LEN: usize = 64;
/// 32-byte DEK plus the Poly1305 tag.
pub const WRAPPED_DEK_LEN: usize = 32 + TAG_LEN;
const MAGIC: &[u8] = b"benixos-d1-block-v4\0";
const AAD_PAYLOAD: &[u8] = b"payload";
const AAD_DEK_WRAP: &[u8] = b"dek-wrap";

/// `K_dek` wrapped under the key derived from `K_epoch` alone (the realm-recovery wrap).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RealmWrap {
    pub nonce: [u8; NONCE_LEN],
    /// `K_dek` (32 bytes) + 16-byte tag.
    pub wrapped_dek: [u8; WRAPPED_DEK_LEN],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct D1Block {
    pub version: u8,
    /// The opaque label of the partition this block belongs to.
    pub tag: PartitionTag,
    pub epoch_id: u64,
    pub nonce: [u8; NONCE_LEN],
    /// AEAD ciphertext of the padded plaintext, followed by the 16-byte Poly1305 tag.
    pub ciphertext: Vec<u8>,
    pub realm_wrap: RealmWrap,
}

/// `domain || version || tag || u64be(epoch)`: every field fixed-width, so the encoding is unambiguous.
fn aad(domain: &[u8], version: u8, tag: &PartitionTag, epoch_id: u64) -> Vec<u8> {
    let mut out = domain.to_vec();
    out.push(version);
    out.extend_from_slice(tag.as_bytes());
    out.extend_from_slice(&epoch_id.to_be_bytes());
    out
}

fn payload_aad(version: u8, tag: &PartitionTag, epoch_id: u64) -> Vec<u8> {
    aad(AAD_PAYLOAD, version, tag, epoch_id)
}

fn dek_wrap_aad(version: u8, tag: &PartitionTag, epoch_id: u64) -> Vec<u8> {
    aad(AAD_DEK_WRAP, version, tag, epoch_id)
}

impl D1Block {
    /// Pad and encrypt `plaintext` under a fresh `K_dek`, wrapped under `k_epoch`, for `(tag, epoch_id)`. Needs only the
    /// epoch key: a granted device can seal, and so can the realm holder via a derived key. A plaintext above
    /// [`MAX_PLAINTEXT_LEN`] is [`D1Error::TooLarge`].
    pub fn seal(
        tag: &PartitionTag,
        epoch_id: u64,
        k_epoch: &KEpoch,
        plaintext: &[u8],
    ) -> D1Result<D1Block> {
        let dek = KDek::generate()?;
        let nonce = random_array::<NONCE_LEN>()?;
        let wrap_nonce = random_array::<NONCE_LEN>()?;
        Self::seal_with(
            BLOCK_VERSION,
            tag,
            epoch_id,
            k_epoch,
            plaintext,
            &dek,
            &nonce,
            &wrap_nonce,
        )
    }

    /// The whole of [`D1Block::seal`] with every random input supplied, for the known-answer tests. `version` is a
    /// parameter so a test can produce a block that was validly sealed for another version; `seal` always passes
    /// [`BLOCK_VERSION`].
    #[allow(clippy::too_many_arguments)]
    fn seal_with(
        version: u8,
        tag: &PartitionTag,
        epoch_id: u64,
        k_epoch: &KEpoch,
        plaintext: &[u8],
        dek: &KDek,
        nonce: &[u8; NONCE_LEN],
        wrap_nonce: &[u8; NONCE_LEN],
    ) -> D1Result<D1Block> {
        if epoch_id == 0 {
            return Err(D1Error::InvalidKey("epoch 0 is not an epoch".into()));
        }
        let padded = pad::pad(plaintext)?;
        let ciphertext = aead_seal_with_nonce(
            dek.as_bytes(),
            nonce,
            &payload_aad(version, tag, epoch_id),
            &padded,
        )?;
        let wrap_key = derive_realm_wrap_key(k_epoch);
        let wrapped = aead_seal_with_nonce(
            wrap_key.as_bytes(),
            wrap_nonce,
            &dek_wrap_aad(version, tag, epoch_id),
            dek.as_bytes(),
        )?;
        let wrapped_dek: [u8; WRAPPED_DEK_LEN] = wrapped
            .try_into()
            .map_err(|_| D1Error::MalformedBlock("dek wrap has the wrong length".into()))?;
        Ok(D1Block {
            version,
            tag: *tag,
            epoch_id,
            nonce: *nonce,
            ciphertext,
            realm_wrap: RealmWrap {
                nonce: *wrap_nonce,
                wrapped_dek,
            },
        })
    }

    /// Decrypt with `k_epoch`, which must be the key for **this block's** tag and `epoch_id`. A wrong key, or any tamper
    /// with version, tag, epoch, nonce, wrapped key or ciphertext, is [`D1Error::AeadAuthFailed`]; a version other than 4
    /// is [`D1Error::MalformedBlock`].
    pub fn open(&self, k_epoch: &KEpoch) -> D1Result<Zeroizing<Vec<u8>>> {
        if self.version != BLOCK_VERSION {
            return Err(D1Error::MalformedBlock(format!(
                "unknown version {}",
                self.version
            )));
        }
        let wrap_key = derive_realm_wrap_key(k_epoch);
        let dek_bytes = Zeroizing::new(aead_open(
            wrap_key.as_bytes(),
            &self.realm_wrap.nonce,
            &dek_wrap_aad(self.version, &self.tag, self.epoch_id),
            &self.realm_wrap.wrapped_dek,
        )?);
        self.open_payload(&dek_bytes)
    }

    /// Disaster-recovery open: decrypt with **only** `K_realm` (no device, no grant). The epoch key is recomputed from
    /// this block's own tag and epoch.
    pub fn open_with_realm(&self, realm: &KRealm) -> D1Result<Zeroizing<Vec<u8>>> {
        let k_epoch = derive_epoch_key_for_tag(realm, &self.tag, self.epoch_id);
        self.open(&k_epoch)
    }

    fn open_payload(&self, dek_bytes: &[u8]) -> D1Result<Zeroizing<Vec<u8>>> {
        if dek_bytes.len() != 32 {
            return Err(D1Error::AeadAuthFailed);
        }
        // Copy into the key and wipe the temporary, so no unzeroized stack copy of K_dek remains.
        let mut arr = [0u8; 32];
        arr.copy_from_slice(dek_bytes);
        let dek = KDek::from_bytes(arr);
        arr.zeroize();
        // The padding is looked at only once the AEAD check has passed: nothing about it is observable to a caller who
        // does not hold the key.
        let padded = Zeroizing::new(aead_open(
            dek.as_bytes(),
            &self.nonce,
            &payload_aad(self.version, &self.tag, self.epoch_id),
            &self.ciphertext,
        )?);
        pad::unpad(&padded)
    }

    /// Deterministic wire bytes.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.push(self.version);
        out.extend_from_slice(self.tag.as_bytes());
        out.extend_from_slice(&self.epoch_id.to_be_bytes());
        out.extend_from_slice(&self.nonce);
        put_lp(&mut out, &self.ciphertext);
        out.extend_from_slice(&self.realm_wrap.nonce);
        out.extend_from_slice(&self.realm_wrap.wrapped_dek);
        out
    }

    /// Strict parser for untrusted bytes: bounded, well-formed, no trailing data. Accepts version 4 only. A stored
    /// ciphertext is exactly one of the padded sizes (from the minimum to the largest padded block) plus the tag, and the
    /// epoch is not 0.
    pub fn from_canonical_bytes(bytes: &[u8]) -> D1Result<D1Block> {
        let mut r = Reader::new(bytes);
        if r.take(MAGIC.len())? != MAGIC {
            return Err(D1Error::MalformedBlock("bad magic".into()));
        }
        let version = r.u8()?;
        if version != BLOCK_VERSION {
            return Err(D1Error::MalformedBlock(format!(
                "unknown version {version}"
            )));
        }
        let tag = PartitionTag::from_bytes(r.array::<PARTITION_TAG_LEN>()?);
        let epoch_id = r.u64()?;
        if epoch_id == 0 {
            return Err(D1Error::MalformedBlock("epoch 0 is not an epoch".into()));
        }
        let nonce = r.array::<NONCE_LEN>()?;
        let ciphertext = r.lp(MAX_PADDED_LEN + TAG_LEN)?.to_vec();
        if ciphertext.len() < MIN_PADDED_LEN + TAG_LEN {
            return Err(D1Error::MalformedBlock(
                "ciphertext shorter than the smallest padded block".into(),
            ));
        }
        if !pad::is_padded_len(ciphertext.len() - TAG_LEN) {
            return Err(D1Error::MalformedBlock(
                "ciphertext is not a padded size".into(),
            ));
        }
        let rw_nonce = r.array::<NONCE_LEN>()?;
        let wrapped_dek = r.array::<WRAPPED_DEK_LEN>()?;
        r.finish()?;
        Ok(D1Block {
            version,
            tag,
            epoch_id,
            nonce,
            ciphertext,
            realm_wrap: RealmWrap {
                nonce: rw_nonce,
                wrapped_dek,
            },
        })
    }

    /// BLAKE3 of the canonical bytes: the block's content address.
    pub fn content_hash(&self) -> [u8; 32] {
        *blake3::hash(&self.to_canonical_bytes()).as_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    fn seq(start: u8) -> [u8; 32] {
        std::array::from_fn(|i| start.wrapping_add(i as u8))
    }

    /// The fixed inputs of the golden block: `K_epoch = 00 01 .. 1f`, `K_dek = 20 21 .. 3f`, payload nonce `40 .. 57`,
    /// wrap nonce `60 .. 77`, tag `a0 .. af`, epoch 7, plaintext `"hello d1"`.
    fn golden(version: u8) -> D1Block {
        D1Block::seal_with(
            version,
            &PartitionTag::from_bytes(std::array::from_fn(|i| 0xa0 + i as u8)),
            7,
            &KEpoch::from_bytes(seq(0)),
            b"hello d1",
            &KDek::from_bytes(seq(0x20)),
            &std::array::from_fn(|i| 0x40 + i as u8),
            &std::array::from_fn(|i| 0x60 + i as u8),
        )
        .unwrap()
    }

    // Produced by a separate program (a from-the-specification BLAKE3, HChaCha20 and ChaCha20-Poly1305 in another
    // language), not by this code: it builds the padded plaintext, both AADs and both AEAD seals by hand from the layout
    // in the module docs. 20 + 1 + 16 + 8 + 24 + 4 + (256 + 16) + 24 + 48 = 417 bytes.
    const GOLDEN_BLOCK: &str = "\
        62656e69786f732d64312d626c6f636b2d76340004a0a1a2a3a4a5a6a7a8a9aaabacadaeaf00000000000000\
        07404142434445464748494a4b4c4d4e4f5051525354555657000001103a216da14e0391b3185e8b09e463e2\
        25f955c7e3d61702433481c12f8e3fc9128a2b41b37cd5fc5f0bf1f5ad3ee8cd1bfbf9db6fe740bb9fe732c5\
        4f4a2d451abe7f35479afc044c86db8a0a0d2f8d7e8c2119f7a58afe4b04842cef555dbcd2e7d89ea39b27d5\
        95ea2835209a115258dd14ec4ca1f8ac2b2ed2d459e1b81736bb1effa3d2ee6b6bf2c404fe5967da6ff3fd04\
        a84fb46473ece8430920ba66cb8945eec4f08342ec4348322ceecff4a243d46cd26581c1382d4af408cc799d\
        8d73090abb5f6702c12370358704ae2d93a38c699b542c3fd47059322fc188ef73bfdaed05592f29e278ca0d\
        791ca4282aa218714213625c175507de505878fb5c21e128727739ba262f866624a002d49b60616263646566\
        6768696a6b6c6d6e6f7071727374757677d2f94e457bde4f1f28062e1691a82b8ba335a4951c61c5879af5eb\
        e5a3efc201e169202459fb294a2034f5467fe31cd5";
    const GOLDEN_HASH: &str = "7c9814b616c12101ee814682c8a67ca43c1f695745049245e1efb34b6bd8e891";

    #[test]
    fn the_golden_block_is_pinned() {
        let want = h(GOLDEN_BLOCK);
        let block = golden(BLOCK_VERSION);
        assert_eq!(block.to_canonical_bytes(), want);
        assert_eq!(hex::encode(block.content_hash()), GOLDEN_HASH);
        assert_eq!(want.len(), 417);
    }

    #[test]
    fn the_golden_bytes_parse_and_open_without_the_sealing_code() {
        let bytes = h(GOLDEN_BLOCK);
        let block = D1Block::from_canonical_bytes(&bytes).unwrap();
        assert_eq!(block.to_canonical_bytes(), bytes);
        let k = KEpoch::from_bytes(seq(0));
        assert_eq!(&*block.open(&k).unwrap(), b"hello d1");
        assert_eq!(block.epoch_id, 7);
        assert_eq!(block.version, 4);
        assert_eq!(block.ciphertext.len(), 256 + TAG_LEN);
    }

    #[test]
    fn the_version_is_bound_into_both_aads() {
        // A block validly sealed for version 3 is not a version-4 block: its header says 3, and relabelled as 4 it fails
        // both AEAD checks (so the version byte is authenticated, not just compared).
        let v3 = golden(3);
        let k = KEpoch::from_bytes(seq(0));
        assert!(matches!(v3.open(&k), Err(D1Error::MalformedBlock(_))));
        assert!(D1Block::from_canonical_bytes(&v3.to_canonical_bytes()).is_err());
        let mut relabelled = v3.clone();
        relabelled.version = BLOCK_VERSION;
        assert_eq!(relabelled.open(&k).unwrap_err(), D1Error::AeadAuthFailed);
        // Each AAD alone: keep the true wrap, swap the payload for the v3 one, and the other way round.
        let v4 = golden(BLOCK_VERSION);
        let mut payload_v3 = v4.clone();
        payload_v3.ciphertext = v3.ciphertext.clone();
        payload_v3.nonce = v3.nonce;
        assert_eq!(payload_v3.open(&k).unwrap_err(), D1Error::AeadAuthFailed);
        let mut wrap_v3 = v4.clone();
        wrap_v3.realm_wrap = v3.realm_wrap.clone();
        assert_eq!(wrap_v3.open(&k).unwrap_err(), D1Error::AeadAuthFailed);
    }

    /// `golden` with one header field changed and everything else (key, DEK, nonces, plaintext) the same.
    fn golden_with(version: u8, tag: u8, epoch: u64) -> D1Block {
        D1Block::seal_with(
            version,
            &PartitionTag::from_bytes([tag; 16]),
            epoch,
            &KEpoch::from_bytes(seq(0)),
            b"hello d1",
            &KDek::from_bytes(seq(0x20)),
            &std::array::from_fn(|i| 0x40 + i as u8),
            &std::array::from_fn(|i| 0x60 + i as u8),
        )
        .unwrap()
    }

    #[test]
    fn the_tag_and_the_epoch_are_each_bound_into_both_aads() {
        let k = KEpoch::from_bytes(seq(0));
        let base = golden_with(BLOCK_VERSION, 1, 7);
        assert_eq!(&*base.open(&k).unwrap(), b"hello d1");
        // The other block differs from the base in exactly one header field. Mixing its payload (or its wrap) into the
        // base must fail the AEAD check of that part alone, because the other part is still the base's own.
        for other in [
            golden_with(BLOCK_VERSION, 2, 7),
            golden_with(BLOCK_VERSION, 1, 8),
        ] {
            let mut payload_mixed = base.clone();
            payload_mixed.ciphertext = other.ciphertext.clone();
            assert_eq!(payload_mixed.open(&k).unwrap_err(), D1Error::AeadAuthFailed);
            let mut wrap_mixed = base.clone();
            wrap_mixed.realm_wrap = other.realm_wrap.clone();
            assert_eq!(wrap_mixed.open(&k).unwrap_err(), D1Error::AeadAuthFailed);
            // And the mixed-in block is itself a valid block under its own header.
            assert_eq!(&*other.open(&k).unwrap(), b"hello d1");
        }
    }

    #[test]
    fn padding_is_checked_only_after_the_aead_and_must_be_canonical() {
        let k = KEpoch::from_bytes(seq(0));
        let good = golden(BLOCK_VERSION);
        let (dek, tag) = (seq(0x20), good.tag);
        let nonce: [u8; NONCE_LEN] = good.nonce;
        let seal_raw = |padded: &[u8]| {
            let mut b = good.clone();
            b.ciphertext = aead_seal_with_nonce(
                &dek,
                &nonce,
                &payload_aad(BLOCK_VERSION, &tag, good.epoch_id),
                padded,
            )
            .unwrap();
            b
        };
        // A canonical padded buffer opens (control) ...
        let mut canonical = vec![0u8; 256];
        canonical[..4].copy_from_slice(&3u32.to_be_bytes());
        canonical[4..7].copy_from_slice(b"abc");
        assert_eq!(&*seal_raw(&canonical).open(&k).unwrap(), b"abc");
        // ... and the same bytes with one non-zero padding byte, length field past the buffer, or the wrong size are
        // authentic but refused as padding errors, never returned.
        let mut dirty = canonical.clone();
        dirty[200] = 1;
        let mut long_field = canonical.clone();
        long_field[..4].copy_from_slice(&0xffff_ffffu32.to_be_bytes());
        let wrong_size = vec![0u8; 257];
        for bad in [dirty, long_field, wrong_size] {
            let err = seal_raw(&bad).open(&k).unwrap_err();
            assert!(
                matches!(&err, D1Error::MalformedBlock(m) if m.starts_with("padding: ")),
                "{err:?}"
            );
        }
        // Without the key nothing about the padding is observable: every single-bit change anywhere in the stored
        // ciphertext is the same opaque AEAD failure.
        for byte in 0..good.ciphertext.len() {
            let mut t = good.clone();
            t.ciphertext[byte] ^= 0x80;
            assert_eq!(
                t.open(&k).unwrap_err(),
                D1Error::AeadAuthFailed,
                "byte {byte}"
            );
        }
    }

    #[test]
    fn the_two_aads_are_distinct_and_fixed_width() {
        let tag = PartitionTag::from_bytes([9; 16]);
        let (p, w) = (payload_aad(4, &tag, 3), dek_wrap_aad(4, &tag, 3));
        assert_ne!(p, w);
        assert_eq!(p.len(), AAD_PAYLOAD.len() + 1 + 16 + 8);
        assert_eq!(w.len(), AAD_DEK_WRAP.len() + 1 + 16 + 8);
        assert!(p.starts_with(b"payload\x04"));
        assert!(w.starts_with(b"dek-wrap\x04"));
        assert!(p.ends_with(&3u64.to_be_bytes()));
    }
}
