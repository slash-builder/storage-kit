//! Break-glass Recovery Card plus the escrow seam (`3.4A+seam`).
//!
//! A card is a freshly generated 256-bit recovery secret and a random 16-byte id. The protected key (`K_realm`, or a
//! separate `household/stewardship` key) is encrypted under a key derived from that secret, producing a
//! [`WrappedRecovery`]. The **card** is what gets printed (as a QR payload and as a checksummed human code); the
//! **wrapped blob** is stored wherever is convenient, including an untrusted escrow, because on its own it is useless.
//!
//! Printed form, both carrying `recovery_id(16) || secret(32) || check(4)`:
//! * QR: `benixos-recovery:v1:<base64url, no padding>`
//! * Human: RFC 4648 base32 in groups of 6 separated by `-`, case-insensitive on input; a mistyped character fails the
//!   BLAKE3-derived 4-byte check with [`D1Error::BadRecoveryCode`] instead of silently producing a wrong secret.
//!
//! ## Standalone offline card
//! For a household that prints one card and loses every device *and* any escrow, [`RecoveryCard::to_standalone_qr_payload`]
//! embeds the [`WrappedRecovery`] next to the card secret: `benixos-recovery-full:v1:<base64url>`.
//! [`RecoveryCard::recover_from_standalone_qr`] needs nothing else; the recovered `K_realm` then opens every block via
//! the per-block realm wrap (`PartitionState::open_with_realm`). The trade-off is that one printout is the whole key.
//!
//! Every [`WrappedRecovery`] carries a [`KeyPurpose`] and a format version, both bound into the AEAD AAD, so a
//! stewardship key cannot be unwrapped through [`RecoveryCard::recover_realm`].
//!
//! ## Escrow seam
//! [`RecoveryEscrowProvider`] only ever receives a [`WrappedRecovery`] (an AEAD blob). The trait cannot be handed a
//! recovery secret, a card or a realm key, so any provider, including a hosted escrow service, is
//! zero-knowledge by construction.

use super::crypto::{aead_open, aead_seal, put_lp, random_array};
use super::error::{D1Error, D1Result};
use super::keys::KRealm;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use std::collections::HashMap;
use std::sync::Mutex;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const QR_PREFIX: &str = "benixos-recovery:v1:";
const CTX_WRAP: &str = "benixos-d1 v1 recovery wrap key";
const CTX_CHECK: &str = "benixos-d1 v1 recovery check digits";
const ID_LEN: usize = 16;
const BODY_LEN: usize = ID_LEN + 32;
const CODE_LEN: usize = BODY_LEN + 4;
/// `version(1) || purpose(2) || recovery_id(16) || nonce(24) || key(32) + tag(16)`.
const WRAPPED_LEN: usize = 1 + 2 + ID_LEN + 24 + 32 + 16;
/// Current [`WrappedRecovery`] format version; bound into the AEAD AAD.
pub const WRAPPED_VERSION: u8 = 1;
/// Self-contained printed card: `benixos-recovery-full:v1:<base64url(id || secret || wrapped || check)>`.
pub const STANDALONE_QR_PREFIX: &str = "benixos-recovery-full:v1:";
const CTX_CHECK_FULL: &str = "benixos-d1 v1 recovery standalone check digits";
const FULL_BODY_LEN: usize = ID_LEN + 32 + WRAPPED_LEN;
const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// What a [`WrappedRecovery`] protects. Bound into the AEAD AAD, so a blob made for one purpose can never be unwrapped as
/// another (a stewardship key cannot come out of [`RecoveryCard::recover_realm`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyPurpose {
    Realm,
    Stewardship,
    Custom(u8),
}

impl KeyPurpose {
    fn to_bytes(self) -> [u8; 2] {
        match self {
            Self::Realm => [1, 0],
            Self::Stewardship => [2, 0],
            Self::Custom(n) => [3, n],
        }
    }

    fn from_bytes(b: [u8; 2]) -> D1Result<Self> {
        match b {
            [1, 0] => Ok(Self::Realm),
            [2, 0] => Ok(Self::Stewardship),
            [3, n] => Ok(Self::Custom(n)),
            _ => Err(D1Error::MalformedBlock(
                "unknown recovery key purpose".into(),
            )),
        }
    }
}

fn check_digits(body: &[u8]) -> [u8; 4] {
    let h = blake3::derive_key(CTX_CHECK, body);
    [h[0], h[1], h[2], h[3]]
}

fn check_digits_full(body: &[u8]) -> [u8; 4] {
    let h = blake3::derive_key(CTX_CHECK_FULL, body);
    [h[0], h[1], h[2], h[3]]
}

fn aad(version: u8, purpose: KeyPurpose, id: &[u8; ID_LEN]) -> Vec<u8> {
    let mut a = b"benixos-recovery-v1".to_vec();
    a.push(version);
    a.extend_from_slice(&purpose.to_bytes());
    put_lp(&mut a, id);
    a
}

fn b32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            out.push(B32[((acc >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(B32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn b32_decode(s: &str) -> D1Result<Vec<u8>> {
    let (mut acc, mut bits) = (0u32, 0u32);
    let mut out = Vec::new();
    for c in s.chars() {
        let v = B32
            .iter()
            .position(|&a| a as char == c)
            .ok_or_else(|| D1Error::BadRecoveryCode(format!("invalid character `{c}`")))?
            as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            out.push(((acc >> (bits - 8)) & 0xff) as u8);
            bits -= 8;
        }
    }
    // Leftover bits are padding and must be zero (canonical encoding only).
    if bits > 0 && (acc & ((1 << bits) - 1)) != 0 {
        return Err(D1Error::BadRecoveryCode("non-canonical padding".into()));
    }
    Ok(out)
}

/// Wrapped protected key. Safe to store anywhere: useless without the card's secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrappedRecovery {
    /// Format version (currently [`WRAPPED_VERSION`]); bound into the AEAD AAD.
    pub version: u8,
    /// What the wrapped key is; bound into the AEAD AAD.
    pub purpose: KeyPurpose,
    pub recovery_id: [u8; 16],
    pub nonce: [u8; 24],
    /// 32-byte key plus the 16-byte tag.
    pub ciphertext: Vec<u8>,
}

impl WrappedRecovery {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(WRAPPED_LEN);
        v.push(self.version);
        v.extend_from_slice(&self.purpose.to_bytes());
        v.extend_from_slice(&self.recovery_id);
        v.extend_from_slice(&self.nonce);
        v.extend_from_slice(&self.ciphertext);
        v
    }

    pub fn from_bytes(b: &[u8]) -> D1Result<Self> {
        if b.len() != WRAPPED_LEN {
            return Err(D1Error::MalformedBlock(
                "wrapped recovery has wrong length".into(),
            ));
        }
        if b[0] != WRAPPED_VERSION {
            return Err(D1Error::MalformedBlock(format!(
                "unknown wrapped recovery version {}",
                b[0]
            )));
        }
        Ok(Self {
            version: b[0],
            purpose: KeyPurpose::from_bytes([b[1], b[2]])?,
            recovery_id: b[3..19].try_into().unwrap(),
            nonce: b[19..43].try_into().unwrap(),
            ciphertext: b[43..].to_vec(),
        })
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryCard {
    recovery_id: [u8; ID_LEN],
    secret: [u8; 32],
}

impl std::fmt::Debug for RecoveryCard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryCard([redacted])")
    }
}

impl RecoveryCard {
    /// Wrap an arbitrary 32-byte key for `purpose` (e.g. the `household/stewardship` partition's key).
    pub fn create(
        protected: &[u8; 32],
        purpose: KeyPurpose,
    ) -> D1Result<(RecoveryCard, WrappedRecovery)> {
        let card = RecoveryCard {
            recovery_id: random_array::<ID_LEN>()?,
            secret: random_array::<32>()?,
        };
        let key = Zeroizing::new(blake3::derive_key(CTX_WRAP, &card.secret));
        let (nonce, ciphertext) = aead_seal(
            &key,
            &aad(WRAPPED_VERSION, purpose, &card.recovery_id),
            protected,
        )?;
        let wrapped = WrappedRecovery {
            version: WRAPPED_VERSION,
            purpose,
            recovery_id: card.recovery_id,
            nonce,
            ciphertext,
        };
        Ok((card, wrapped))
    }

    pub fn create_for_realm(realm: &KRealm) -> D1Result<(RecoveryCard, WrappedRecovery)> {
        Self::create(realm.as_bytes(), KeyPurpose::Realm)
    }

    pub fn recovery_id(&self) -> [u8; 16] {
        self.recovery_id
    }

    fn payload(&self) -> Zeroizing<Vec<u8>> {
        let mut p = Vec::with_capacity(CODE_LEN);
        p.extend_from_slice(&self.recovery_id);
        p.extend_from_slice(&self.secret);
        let c = check_digits(&p);
        p.extend_from_slice(&c);
        Zeroizing::new(p)
    }

    fn from_payload(p: &[u8]) -> D1Result<Self> {
        if p.len() != CODE_LEN {
            return Err(D1Error::BadRecoveryCode("wrong length".into()));
        }
        let (body, check) = p.split_at(BODY_LEN);
        if check_digits(body) != check {
            return Err(D1Error::BadRecoveryCode("check digits do not match".into()));
        }
        Ok(Self {
            recovery_id: body[..ID_LEN].try_into().unwrap(),
            secret: body[ID_LEN..].try_into().unwrap(),
        })
    }

    /// QR-encodable string.
    pub fn to_qr_payload(&self) -> String {
        format!(
            "{QR_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(self.payload().as_slice())
        )
    }

    pub fn from_qr_payload(s: &str) -> D1Result<Self> {
        let b64 = s.trim().strip_prefix(QR_PREFIX).ok_or_else(|| {
            D1Error::BadRecoveryCode("missing benixos-recovery:v1: prefix".into())
        })?;
        let raw = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(b64)
                .map_err(|_| D1Error::BadRecoveryCode("bad base64url".into()))?,
        );
        Self::from_payload(&raw)
    }

    /// Human-readable backup code, e.g. `ABCDEF-GHIJKL-...`.
    pub fn to_human_code(&self) -> String {
        let s = b32_encode(self.payload().as_slice());
        s.as_bytes()
            .chunks(6)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("-")
    }

    /// Accepts any case; ignores dashes and whitespace.
    pub fn from_human_code(s: &str) -> D1Result<Self> {
        let clean: Zeroizing<String> = Zeroizing::new(
            s.chars()
                .filter(|c| !c.is_whitespace() && *c != '-')
                .map(|c| c.to_ascii_uppercase())
                .collect(),
        );
        let raw = Zeroizing::new(b32_decode(&clean)?);
        Self::from_payload(&raw)
    }

    /// Unwrap the protected key, requiring it to have been wrapped for `expected` purpose (checked before any
    /// decryption, and also bound into the AEAD AAD so editing the purpose field cannot bypass it). A wrong card or
    /// tampered blob fails AEAD authentication.
    pub fn recover(
        &self,
        wrapped: &WrappedRecovery,
        expected: KeyPurpose,
    ) -> D1Result<Zeroizing<[u8; 32]>> {
        if wrapped.purpose != expected {
            return Err(D1Error::PurposeMismatch {
                expected: format!("{expected:?}"),
                found: format!("{:?}", wrapped.purpose),
            });
        }
        if wrapped.recovery_id != self.recovery_id {
            return Err(D1Error::BadRecoveryCode(
                "card does not match this wrapped key".into(),
            ));
        }
        let key = Zeroizing::new(blake3::derive_key(CTX_WRAP, &self.secret));
        let pt = Zeroizing::new(aead_open(
            &key,
            &wrapped.nonce,
            &aad(wrapped.version, wrapped.purpose, &self.recovery_id),
            &wrapped.ciphertext,
        )?);
        let arr: [u8; 32] = pt
            .as_slice()
            .try_into()
            .map_err(|_| D1Error::AeadAuthFailed)?;
        Ok(Zeroizing::new(arr))
    }

    /// Recover `K_realm`. Only accepts a blob wrapped with [`KeyPurpose::Realm`].
    pub fn recover_realm(&self, wrapped: &WrappedRecovery) -> D1Result<KRealm> {
        Ok(KRealm::from_bytes(
            *self.recover(wrapped, KeyPurpose::Realm)?,
        ))
    }

    // -- Standalone (fully offline) printed card ------------------------------------------------------------------

    /// One self-contained QR string: the card secret **and** the wrapped key, so a single printed card recovers the
    /// protected key with no device and no escrow. Format
    /// `benixos-recovery-full:v1:<base64url(recovery_id || secret || wrapped || check)>`.
    ///
    /// **Trust trade-off:** unlike the split card, whoever holds this one printout holds the key outright; there is no
    /// separate blob to withhold. Treat it like a physical safe key. `wrapped` must be this card's own blob.
    pub fn to_standalone_qr_payload(&self, wrapped: &WrappedRecovery) -> D1Result<String> {
        if wrapped.recovery_id != self.recovery_id {
            return Err(D1Error::BadRecoveryCode(
                "card does not match this wrapped key".into(),
            ));
        }
        let mut body = Zeroizing::new(Vec::with_capacity(FULL_BODY_LEN + 4));
        body.extend_from_slice(&self.recovery_id);
        body.extend_from_slice(&self.secret);
        body.extend_from_slice(&wrapped.to_bytes());
        let c = check_digits_full(&body);
        body.extend_from_slice(&c);
        Ok(format!(
            "{STANDALONE_QR_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(body.as_slice())
        ))
    }

    fn parse_standalone(qr: &str) -> D1Result<(RecoveryCard, WrappedRecovery)> {
        let b64 = qr
            .trim()
            .strip_prefix(STANDALONE_QR_PREFIX)
            .ok_or_else(|| {
                D1Error::BadRecoveryCode("missing benixos-recovery-full:v1: prefix".into())
            })?;
        let raw = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(b64)
                .map_err(|_| D1Error::BadRecoveryCode("bad base64url".into()))?,
        );
        if raw.len() != FULL_BODY_LEN + 4 {
            return Err(D1Error::BadRecoveryCode("wrong length".into()));
        }
        let (body, check) = raw.split_at(FULL_BODY_LEN);
        if check_digits_full(body) != check {
            return Err(D1Error::BadRecoveryCode("check digits do not match".into()));
        }
        let card = RecoveryCard {
            recovery_id: body[..ID_LEN].try_into().unwrap(),
            secret: body[ID_LEN..ID_LEN + 32].try_into().unwrap(),
        };
        let wrapped = WrappedRecovery::from_bytes(&body[ID_LEN + 32..])?;
        if wrapped.recovery_id != card.recovery_id {
            return Err(D1Error::BadRecoveryCode(
                "card id does not match the embedded wrapped key".into(),
            ));
        }
        Ok((card, wrapped))
    }

    /// Scan a standalone printed card and unwrap its key, demanding `expected_purpose`.
    pub fn recover_from_standalone_qr(
        qr: &str,
        expected_purpose: KeyPurpose,
    ) -> D1Result<Zeroizing<[u8; 32]>> {
        let (card, wrapped) = Self::parse_standalone(qr)?;
        card.recover(&wrapped, expected_purpose)
    }

    /// [`Self::recover_from_standalone_qr`] for [`KeyPurpose::Realm`], returning the recovered `K_realm`.
    pub fn recover_realm_from_standalone_qr(qr: &str) -> D1Result<KRealm> {
        Ok(KRealm::from_bytes(*Self::recover_from_standalone_qr(
            qr,
            KeyPurpose::Realm,
        )?))
    }
}

/// Where a [`WrappedRecovery`] can be parked off the household's own devices.
///
/// **Zero-knowledge contract:** implementations only ever see AEAD-wrapped blobs. The recovery secret never crosses this
/// trait, so a hosted provider learns nothing it could use. Methods take
/// `&self` so a provider can be a shared network client.
pub trait RecoveryEscrowProvider: Send + Sync {
    fn store_wrapped_recovery(&self, wrapped: &WrappedRecovery) -> D1Result<()>;
    fn fetch_wrapped_recovery(&self, recovery_id: &[u8; 16]) -> D1Result<Option<WrappedRecovery>>;
    /// `true` if something was deleted.
    fn delete_wrapped_recovery(&self, recovery_id: &[u8; 16]) -> D1Result<bool>;
}

/// In-memory provider for tests. Keeps the raw bytes it was given, so tests can inspect exactly what an escrow sees.
#[derive(Default)]
pub struct InMemoryEscrow {
    blobs: Mutex<HashMap<[u8; 16], Vec<u8>>>,
}

impl InMemoryEscrow {
    pub fn new() -> Self {
        Self::default()
    }

    /// Everything this escrow holds, as raw bytes.
    pub fn raw_contents(&self) -> Vec<Vec<u8>> {
        self.blobs.lock().unwrap().values().cloned().collect()
    }
}

impl RecoveryEscrowProvider for InMemoryEscrow {
    fn store_wrapped_recovery(&self, wrapped: &WrappedRecovery) -> D1Result<()> {
        self.blobs
            .lock()
            .unwrap()
            .insert(wrapped.recovery_id, wrapped.to_bytes());
        Ok(())
    }

    fn fetch_wrapped_recovery(&self, id: &[u8; 16]) -> D1Result<Option<WrappedRecovery>> {
        self.blobs
            .lock()
            .unwrap()
            .get(id)
            .map(|b| WrappedRecovery::from_bytes(b))
            .transpose()
    }

    fn delete_wrapped_recovery(&self, id: &[u8; 16]) -> D1Result<bool> {
        Ok(self.blobs.lock().unwrap().remove(id).is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_has_exactly_the_characters_the_bits_need_and_reads_back() {
        // Five bytes are forty bits, exactly eight characters: nothing is added when no bits are left over.
        assert_eq!(b32_encode(&[0u8; 5]), "AAAAAAAA");
        assert_eq!(b32_encode(&[0xffu8; 5]), "77777777");
        assert_eq!(b32_encode(&[]), "");
        for len in 0..=40usize {
            let data: Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_mul(37) ^ 0x5a)
                .collect();
            let text = b32_encode(&data);
            assert_eq!(text.len(), (len * 8).div_ceil(5), "{len}");
            assert_eq!(b32_decode(&text).unwrap(), data, "{len}");
        }
        // Padding bits must be zero.
        assert!(b32_decode("AB").is_err());
    }
}
