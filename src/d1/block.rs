//! The D-1 encrypted block: an XChaCha20-Poly1305 envelope over one plaintext block.
//!
//! * Payload: `AEAD(K_dek, nonce, plaintext, aad = "payload" || version || partition || epoch_id)`, random 24-byte nonce.
//! * Each enrolled device gets `K_dek` wrapped under `derive_device_wrap_key(K_epoch, device_secret, device_id)` with
//!   `aad = "wrap" || version || partition || epoch_id || device_id`, so neither a wrapped key nor the payload can be moved
//!   to another partition, epoch or device.
//! * Every block also carries one **realm-recovery wrap** of `K_dek`, keyed from `K_epoch` alone
//!   (`derive_realm_wrap_key`) with `aad = "realm-wrap" || version || partition || epoch_id || recovery tag`. It is
//!   distinct from the device wraps, so [`D1Block::open_with_realm`] decrypts with only a recovered `K_realm`.
//! * The block's address is `blake3(canonical bytes)` (ciphertext hash, matching the L6 design). Canonical bytes are
//!   deterministic: wrapped keys are sorted by device id and the parser rejects anything unsorted, duplicated, oversized
//!   or with trailing bytes.

use super::crypto::{aead_open, aead_seal, put_lp, Reader, NONCE_LEN, TAG_LEN};
use super::error::{D1Error, D1Result};
use super::keys::{
    derive_device_wrap_key, derive_epoch_key, derive_realm_wrap_key, DeviceWrapSecret, KDek,
    KEpoch, KRealm,
};
use zeroize::Zeroizing;

/// Version 2 adds the mandatory realm-recovery wrap (see the module docs).
pub const BLOCK_VERSION: u8 = 2;
pub const MAX_PLAINTEXT_LEN: usize = 16 * 1024 * 1024;
pub const MAX_DEVICES: usize = 64;
pub const MAX_PARTITION_LEN: usize = 128;
pub const MAX_DEVICE_ID_LEN: usize = 64;
/// 32-byte DEK plus the Poly1305 tag.
const WRAPPED_DEK_LEN: usize = 32 + TAG_LEN;
const MAGIC: &[u8] = b"benixos-d1-block-v2\0";
/// Domain tag bound into the realm-wrap AAD.
const RECOVERY_TAG: &[u8] = b"benixos-d1-realm-recovery";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrappedDeviceKey {
    pub device_id: String,
    pub wrap_nonce: [u8; 24],
    /// `K_dek` (32 bytes) + 16-byte tag.
    pub wrapped_dek: Vec<u8>,
}

/// `K_dek` wrapped under the realm-recovery key (derived from `K_epoch` alone).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RealmWrap {
    pub nonce: [u8; 24],
    /// `K_dek` (32 bytes) + 16-byte tag.
    pub wrapped_dek: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct D1Block {
    pub version: u8,
    pub partition: String,
    pub epoch_id: u64,
    pub nonce: [u8; 24],
    /// AEAD ciphertext followed by the 16-byte Poly1305 tag.
    pub ciphertext: Vec<u8>,
    pub wrapped_keys: Vec<WrappedDeviceKey>,
    pub realm_wrap: RealmWrap,
}

fn realm_wrap_aad(version: u8, partition: &str, epoch_id: u64) -> Vec<u8> {
    let mut aad = b"realm-wrap".to_vec();
    aad.push(version);
    put_lp(&mut aad, partition.as_bytes());
    aad.extend_from_slice(&epoch_id.to_be_bytes());
    put_lp(&mut aad, RECOVERY_TAG);
    aad
}

fn payload_aad(version: u8, partition: &str, epoch_id: u64) -> Vec<u8> {
    let mut aad = b"payload".to_vec();
    aad.push(version);
    put_lp(&mut aad, partition.as_bytes());
    aad.extend_from_slice(&epoch_id.to_be_bytes());
    aad
}

fn wrap_aad(version: u8, partition: &str, epoch_id: u64, device_id: &str) -> Vec<u8> {
    let mut aad = b"wrap".to_vec();
    aad.push(version);
    put_lp(&mut aad, partition.as_bytes());
    aad.extend_from_slice(&epoch_id.to_be_bytes());
    put_lp(&mut aad, device_id.as_bytes());
    aad
}

fn check_ids(partition: &str, devices: &[&str]) -> D1Result<()> {
    if partition.is_empty() || partition.len() > MAX_PARTITION_LEN {
        return Err(D1Error::InvalidPartition("length out of range".into()));
    }
    if devices.len() > MAX_DEVICES {
        return Err(D1Error::TooManyDevices(MAX_DEVICES));
    }
    for d in devices {
        if d.is_empty() || d.len() > MAX_DEVICE_ID_LEN {
            return Err(D1Error::MalformedBlock(
                "device id length out of range".into(),
            ));
        }
    }
    Ok(())
}

impl D1Block {
    /// Encrypt `plaintext` for `devices` (`(device_id, wrap_secret)`) under the partition's `K_epoch` for `epoch_id`.
    pub fn seal(
        partition: &str,
        epoch_id: u64,
        k_epoch: &KEpoch,
        plaintext: &[u8],
        devices: &[(&str, &DeviceWrapSecret)],
    ) -> D1Result<D1Block> {
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(D1Error::TooLarge(format!(
                "{} byte plaintext",
                plaintext.len()
            )));
        }
        let ids: Vec<&str> = devices.iter().map(|(d, _)| *d).collect();
        check_ids(partition, &ids)?;
        let mut sorted: Vec<&str> = ids.clone();
        sorted.sort_unstable();
        if sorted.windows(2).any(|w| w[0] == w[1]) {
            return Err(D1Error::MalformedBlock("duplicate device id".into()));
        }

        let dek = KDek::generate()?;
        let (nonce, ciphertext) = aead_seal(
            dek.as_bytes(),
            &payload_aad(BLOCK_VERSION, partition, epoch_id),
            plaintext,
        )?;

        let mut wrapped_keys = Vec::with_capacity(devices.len());
        for (device_id, secret) in devices {
            let wk = derive_device_wrap_key(k_epoch, secret, device_id);
            let (wrap_nonce, wrapped_dek) = aead_seal(
                wk.as_bytes(),
                &wrap_aad(BLOCK_VERSION, partition, epoch_id, device_id),
                dek.as_bytes(),
            )?;
            wrapped_keys.push(WrappedDeviceKey {
                device_id: (*device_id).to_string(),
                wrap_nonce,
                wrapped_dek,
            });
        }
        wrapped_keys.sort_by(|a, b| a.device_id.cmp(&b.device_id));

        let rk = derive_realm_wrap_key(k_epoch);
        let (rw_nonce, rw_dek) = aead_seal(
            rk.as_bytes(),
            &realm_wrap_aad(BLOCK_VERSION, partition, epoch_id),
            dek.as_bytes(),
        )?;

        Ok(D1Block {
            version: BLOCK_VERSION,
            partition: partition.to_string(),
            epoch_id,
            nonce,
            ciphertext,
            wrapped_keys,
            realm_wrap: RealmWrap {
                nonce: rw_nonce,
                wrapped_dek: rw_dek,
            },
        })
    }

    /// Decrypt as `device_id`. `k_epoch` must be the key for **this block's** `epoch_id`.
    ///
    /// * No wrapped key for the device -> [`D1Error::KeyMissing`] (revoked before this block was written).
    /// * Wrong `K_epoch`/device secret, or any tamper with version, partition, epoch, device id, nonce, wrapped key or
    ///   ciphertext -> [`D1Error::AeadAuthFailed`].
    pub fn open(
        &self,
        k_epoch: &KEpoch,
        device_id: &str,
        secret: &DeviceWrapSecret,
    ) -> D1Result<Zeroizing<Vec<u8>>> {
        if self.version != BLOCK_VERSION {
            return Err(D1Error::MalformedBlock(format!(
                "unknown version {}",
                self.version
            )));
        }
        let wk_entry = self
            .wrapped_keys
            .iter()
            .find(|w| w.device_id == device_id)
            .ok_or_else(|| D1Error::KeyMissing(device_id.to_string()))?;
        let wk = derive_device_wrap_key(k_epoch, secret, device_id);
        let dek_bytes = Zeroizing::new(aead_open(
            wk.as_bytes(),
            &wk_entry.wrap_nonce,
            &wrap_aad(self.version, &self.partition, self.epoch_id, device_id),
            &wk_entry.wrapped_dek,
        )?);
        self.open_payload(&dek_bytes)
    }

    /// Disaster-recovery open: decrypt with **only** `K_realm` (no device, no device secret). The epoch key is
    /// recomputed from this block's own partition and epoch.
    pub fn open_with_realm(&self, realm: &KRealm) -> D1Result<Zeroizing<Vec<u8>>> {
        let k_epoch = derive_epoch_key(realm, &self.partition, self.epoch_id);
        self.open_with_epoch_key(&k_epoch)
    }

    /// Like [`D1Block::open_with_realm`] but from an already-derived `K_epoch` (e.g. an imported bundle's epoch key).
    pub fn open_with_epoch_key(&self, k_epoch: &KEpoch) -> D1Result<Zeroizing<Vec<u8>>> {
        if self.version != BLOCK_VERSION {
            return Err(D1Error::MalformedBlock(format!(
                "unknown version {}",
                self.version
            )));
        }
        let rk = derive_realm_wrap_key(k_epoch);
        let dek_bytes = Zeroizing::new(aead_open(
            rk.as_bytes(),
            &self.realm_wrap.nonce,
            &realm_wrap_aad(self.version, &self.partition, self.epoch_id),
            &self.realm_wrap.wrapped_dek,
        )?);
        self.open_payload(&dek_bytes)
    }

    fn open_payload(&self, dek_bytes: &[u8]) -> D1Result<Zeroizing<Vec<u8>>> {
        let dek_arr: Zeroizing<[u8; 32]> =
            Zeroizing::new(dek_bytes.try_into().map_err(|_| D1Error::AeadAuthFailed)?);
        let dek = KDek::from_bytes(*dek_arr);
        let pt = aead_open(
            dek.as_bytes(),
            &self.nonce,
            &payload_aad(self.version, &self.partition, self.epoch_id),
            &self.ciphertext,
        )?;
        Ok(Zeroizing::new(pt))
    }

    /// Deterministic wire bytes.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.push(self.version);
        put_lp(&mut out, self.partition.as_bytes());
        out.extend_from_slice(&self.epoch_id.to_be_bytes());
        out.extend_from_slice(&self.nonce);
        put_lp(&mut out, &self.ciphertext);
        out.extend_from_slice(&(self.wrapped_keys.len() as u16).to_be_bytes());
        for w in &self.wrapped_keys {
            put_lp(&mut out, w.device_id.as_bytes());
            out.extend_from_slice(&w.wrap_nonce);
            put_lp(&mut out, &w.wrapped_dek);
        }
        out.extend_from_slice(&self.realm_wrap.nonce);
        put_lp(&mut out, &self.realm_wrap.wrapped_dek);
        out
    }

    /// Strict parser for untrusted bytes: bounded, sorted, no duplicates, no trailing data.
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
        let partition = std::str::from_utf8(r.lp(MAX_PARTITION_LEN)?)
            .map_err(|_| D1Error::MalformedBlock("partition not utf-8".into()))?
            .to_string();
        let epoch_id = r.u64()?;
        let nonce = r.array::<NONCE_LEN>()?;
        let ciphertext = r.lp(MAX_PLAINTEXT_LEN + TAG_LEN)?.to_vec();
        if ciphertext.len() < TAG_LEN {
            return Err(D1Error::MalformedBlock(
                "ciphertext shorter than tag".into(),
            ));
        }
        let count = r.u16()? as usize;
        if count > MAX_DEVICES {
            return Err(D1Error::TooManyDevices(MAX_DEVICES));
        }
        let mut wrapped_keys: Vec<WrappedDeviceKey> = Vec::with_capacity(count);
        for _ in 0..count {
            let device_id = std::str::from_utf8(r.lp(MAX_DEVICE_ID_LEN)?)
                .map_err(|_| D1Error::MalformedBlock("device id not utf-8".into()))?
                .to_string();
            if device_id.is_empty() {
                return Err(D1Error::MalformedBlock("empty device id".into()));
            }
            let wrap_nonce = r.array::<NONCE_LEN>()?;
            let wrapped_dek = r.lp(WRAPPED_DEK_LEN)?.to_vec();
            if wrapped_dek.len() != WRAPPED_DEK_LEN {
                return Err(D1Error::MalformedBlock(
                    "wrapped dek has wrong length".into(),
                ));
            }
            if let Some(prev) = wrapped_keys.last() {
                if prev.device_id >= device_id {
                    return Err(D1Error::MalformedBlock(
                        "wrapped keys not strictly sorted".into(),
                    ));
                }
            }
            wrapped_keys.push(WrappedDeviceKey {
                device_id,
                wrap_nonce,
                wrapped_dek,
            });
        }
        let rw_nonce = r.array::<NONCE_LEN>()?;
        let rw_dek = r.lp(WRAPPED_DEK_LEN)?.to_vec();
        if rw_dek.len() != WRAPPED_DEK_LEN {
            return Err(D1Error::MalformedBlock(
                "realm wrap has wrong length".into(),
            ));
        }
        r.finish()?;
        Ok(D1Block {
            version,
            partition,
            epoch_id,
            nonce,
            ciphertext,
            wrapped_keys,
            realm_wrap: RealmWrap {
                nonce: rw_nonce,
                wrapped_dek: rw_dek,
            },
        })
    }

    /// BLAKE3 of the canonical bytes: the block's content address.
    pub fn content_hash(&self) -> [u8; 32] {
        *blake3::hash(&self.to_canonical_bytes()).as_bytes()
    }
}
