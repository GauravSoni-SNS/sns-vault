#![forbid(unsafe_code)]
//! Vault header: everything needed to turn a passphrase back into the VEK.
//! Nothing in it is secret — the VEK is wrapped, and the KDF parameters and salt
//! are public by design — but every field is bound into the wrapped-VEK AAD, so
//! none of it can be altered without the unwrap failing.

use crate::aead::NONCE_LEN;
use crate::cbor::{Reader, Writer};
use crate::error::{Result, VaultError};
use crate::kdf::{KdfParams, KDF_ALG_ARGON2ID, SALT_LEN};
use crate::recovery::{RecoveryBlob, WRAPPED_VEK_RECOVERY_LEN};
use crate::{aad, aead};

/// 32-byte VEK + 16-byte Poly1305 tag.
pub const WRAPPED_VEK_LEN: usize = 32 + aead::TAG_LEN;

/// A header with no recovery key: the shape every vault had before L7.
const FIELDS_V1: usize = 11;
/// With a recovery wrapping: salt, nonce and wrapped VEK appended.
const FIELDS_V2: usize = 14;
/// With the vault's own secrets (L7): every optional section always present,
/// empty when absent, so the shape is fixed and canonical.
const FIELDS_V3: usize = 18;

/// The vault's identity key and guard key, wrapped under a VEK subkey.
///
/// The identity key signs manifests. Unlike the L6 VEK-derived signing key it is
/// the same across rotations, which is what lets a guardian — who never holds
/// the VEK — keep verifying manifests after the vault key changes. The guard key
/// is the vault-side half of every guarded item's key (see `guarded.rs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretsBlob {
    /// Public, so a guardian can be given it at pairing and verify manifests.
    pub identity_pub: [u8; 32],
    pub nonce: [u8; NONCE_LEN],
    pub wrapped: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultHeader {
    pub vault_id: [u8; 16],
    pub key_generation: u16,
    pub kdf: KdfParams,
    pub salt: [u8; SALT_LEN],
    pub wrapped_vek_nonce: [u8; NONCE_LEN],
    pub wrapped_vek: [u8; WRAPPED_VEK_LEN],
    pub created_at: u64,
    /// The VEK wrapped under the recovery key (Part V §2).
    ///
    /// `None` for a vault created before recovery keys existed, or by someone
    /// who declined one. Its absence is not an error and must never be treated
    /// as one — it is a vault with exactly one way in, which is a choice its
    /// owner is allowed to make and should be reminded of.
    pub recovery: Option<RecoveryBlob>,
    /// The recovery key's X25519 public key, for its role as the guardian of
    /// last resort. Present exactly when `recovery` is.
    pub recovery_guard_pub: Option<[u8; 32]>,
    /// Absent on vaults created before L7; created on their first unlock.
    pub secrets: Option<SecretsBlob>,
}

impl VaultHeader {
    pub fn encode(&self) -> Vec<u8> {
        // A vault with no recovery key encodes exactly as it always did, so
        // upgrading the client does not rewrite every existing header.
        let fields = if self.secrets.is_some() {
            FIELDS_V3
        } else if self.recovery.is_some() {
            FIELDS_V2
        } else {
            FIELDS_V1
        };
        let mut w = Writer::with_capacity(360);
        w.map(fields)
            .key(0).uint(u64::from(aad::FORMAT_VERSION))
            .key(1).bytes(&self.vault_id)
            .key(2).uint(u64::from(self.key_generation))
            .key(3).uint(u64::from(KDF_ALG_ARGON2ID))
            .key(4).uint(u64::from(self.kdf.mem_kib))
            .key(5).uint(u64::from(self.kdf.iterations))
            .key(6).uint(u64::from(self.kdf.parallelism))
            .key(7).bytes(&self.salt)
            .key(8).bytes(&self.wrapped_vek_nonce)
            .key(9).bytes(&self.wrapped_vek)
            .key(10).uint(self.created_at);
        if let Some(sec) = self.secrets.as_ref() {
            // `fields` is FIELDS_V3 exactly when secrets are present (above).
            match &self.recovery {
                Some(r) => w.key(11).bytes(&r.salt).key(12).bytes(&r.nonce).key(13).bytes(&r.wrapped),
                None => w.key(11).bytes(&[]).key(12).bytes(&[]).key(13).bytes(&[]),
            };
            w.key(14).bytes(self.recovery_guard_pub.as_ref().map_or(&[][..], |k| &k[..]));
            w.key(15).bytes(&sec.identity_pub).key(16).bytes(&sec.nonce).key(17).bytes(&sec.wrapped);
        } else if let Some(r) = &self.recovery {
            w.key(11).bytes(&r.salt).key(12).bytes(&r.nonce).key(13).bytes(&r.wrapped);
        }
        w.into_bytes().to_vec()
    }

    /// Strict decode. KDF parameters are range-checked here, before any
    /// derivation is attempted with them.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let fields = r.map(FIELDS_V3)?;
        if fields != FIELDS_V1 && fields != FIELDS_V2 && fields != FIELDS_V3 {
            return Err(VaultError::Malformed("header field count"));
        }
        r.key(0)?;
        if r.uint()? != u64::from(aad::FORMAT_VERSION) {
            return Err(VaultError::UnsupportedVersion);
        }
        r.key(1)?;
        let vault_id = r.bytes_exact::<16>()?;
        r.key(2)?;
        let key_generation = u16::try_from(r.uint()?).map_err(|_| VaultError::Malformed("key generation"))?;
        r.key(3)?;
        if r.uint()? != u64::from(KDF_ALG_ARGON2ID) {
            return Err(VaultError::UnsupportedVersion);
        }
        r.key(4)?;
        let mem_kib = u32::try_from(r.uint()?).map_err(|_| VaultError::KdfAboveCeiling)?;
        r.key(5)?;
        let iterations = u32::try_from(r.uint()?).map_err(|_| VaultError::KdfAboveCeiling)?;
        r.key(6)?;
        let parallelism = u8::try_from(r.uint()?).map_err(|_| VaultError::KdfAboveCeiling)?;
        r.key(7)?;
        let salt = r.bytes_exact::<SALT_LEN>()?;
        r.key(8)?;
        let wrapped_vek_nonce = r.bytes_exact::<NONCE_LEN>()?;
        r.key(9)?;
        let wrapped_vek = r.bytes_exact::<WRAPPED_VEK_LEN>()?;
        r.key(10)?;
        let created_at = r.uint()?;

        let mut recovery_guard_pub = None;
        let mut secrets = None;
        let recovery = if fields == FIELDS_V2 {
            r.key(11)?;
            let salt = r.bytes_exact::<SALT_LEN>()?;
            r.key(12)?;
            let nonce = r.bytes_exact::<NONCE_LEN>()?;
            r.key(13)?;
            let wrapped = r.bytes_exact::<WRAPPED_VEK_RECOVERY_LEN>()?;
            Some(RecoveryBlob { salt, nonce, wrapped })
        } else if fields == FIELDS_V3 {
            r.key(11)?;
            let salt = r.bytes(SALT_LEN)?;
            r.key(12)?;
            let nonce = r.bytes(NONCE_LEN)?;
            r.key(13)?;
            let wrapped = r.bytes(WRAPPED_VEK_RECOVERY_LEN)?;
            r.key(14)?;
            let guard = r.bytes(32)?;
            r.key(15)?;
            let identity_pub = r.bytes_exact::<32>()?;
            r.key(16)?;
            let s_nonce = r.bytes_exact::<NONCE_LEN>()?;
            r.key(17)?;
            let s_wrapped = r.bytes(256)?.to_vec();
            secrets = Some(SecretsBlob { identity_pub, nonce: s_nonce, wrapped: s_wrapped });

            // All three recovery fields present, or none of them. Anything in
            // between is a corrupt header, not a vault without a recovery key.
            match (salt.len(), nonce.len(), wrapped.len(), guard.len()) {
                (0, 0, 0, 0) => None,
                (SALT_LEN, NONCE_LEN, WRAPPED_VEK_RECOVERY_LEN, 32) => {
                    let mut g = [0u8; 32];
                    g.copy_from_slice(guard);
                    recovery_guard_pub = Some(g);
                    Some(RecoveryBlob {
                        salt: salt.try_into().map_err(|_| VaultError::Malformed("recovery salt"))?,
                        nonce: nonce.try_into().map_err(|_| VaultError::Malformed("recovery nonce"))?,
                        wrapped: wrapped.try_into().map_err(|_| VaultError::Malformed("recovery wrapping"))?,
                    })
                }
                _ => return Err(VaultError::Malformed("partial recovery section")),
            }
        } else {
            None
        };
        r.finish()?;

        let kdf = KdfParams { mem_kib, iterations, parallelism };
        kdf.validate()?;
        if key_generation == 0 {
            return Err(VaultError::Malformed("key generation"));
        }
        Ok(Self {
            vault_id,
            key_generation,
            kdf,
            salt,
            wrapped_vek_nonce,
            wrapped_vek,
            created_at,
            recovery,
            recovery_guard_pub,
            secrets,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> VaultHeader {
        VaultHeader {
            vault_id: [1; 16],
            key_generation: 1,
            kdf: KdfParams::DESKTOP_2026,
            salt: [2; 16],
            wrapped_vek_nonce: [3; 24],
            wrapped_vek: [4; 48],
            created_at: 1_700_000_000_000,
            recovery: None,
            recovery_guard_pub: None,
            secrets: None,
        }
    }

    fn with_recovery() -> VaultHeader {
        VaultHeader {
            recovery: Some(RecoveryBlob { salt: [5; 16], nonce: [6; 24], wrapped: [7; 48] }),
            ..sample()
        }
    }

    #[test]
    fn round_trip() {
        let h = sample();
        let bytes = h.encode();
        assert_eq!(VaultHeader::decode(&bytes).unwrap(), h);
        assert_eq!(VaultHeader::decode(&bytes).unwrap().encode(), bytes);
    }

    /// A header written before recovery keys existed must still open, and must
    /// re-encode to the same bytes. A vault that stops opening because the client
    /// was upgraded is a data-loss bug, not a compatibility inconvenience.
    #[test]
    fn a_pre_recovery_header_still_opens_and_is_not_rewritten() {
        let h = sample();
        let bytes = h.encode();
        let back = VaultHeader::decode(&bytes).unwrap();
        assert_eq!(back.recovery, None);
        assert_eq!(back.encode(), bytes);
    }

    #[test]
    fn a_header_with_a_recovery_wrapping_round_trips() {
        let h = with_recovery();
        let bytes = h.encode();
        assert_eq!(VaultHeader::decode(&bytes).unwrap(), h);
        assert_eq!(VaultHeader::decode(&bytes).unwrap().encode(), bytes);
        assert_ne!(bytes, sample().encode(), "the two shapes must be distinguishable");
    }

    fn with_secrets(recovery: bool) -> VaultHeader {
        let mut h = if recovery { with_recovery() } else { sample() };
        if recovery {
            h.recovery_guard_pub = Some([8; 32]);
        }
        h.secrets = Some(SecretsBlob { identity_pub: [9; 32], nonce: [10; 24], wrapped: vec![11; 80] });
        h
    }

    #[test]
    fn an_l7_header_round_trips_with_and_without_a_recovery_key() {
        for recovery in [false, true] {
            let h = with_secrets(recovery);
            let bytes = h.encode();
            let back = VaultHeader::decode(&bytes).unwrap();
            assert_eq!(back, h);
            assert_eq!(back.encode(), bytes, "encoding is not canonical");
        }
    }

    /// Every older shape must still open. Losing access to a vault because the
    /// client was upgraded is a data-loss bug.
    #[test]
    fn every_older_header_shape_still_opens() {
        for h in [sample(), with_recovery()] {
            let back = VaultHeader::decode(&h.encode()).unwrap();
            assert_eq!(back.secrets, None);
            assert_eq!(back.recovery_guard_pub, None);
        }
    }

    #[test]
    fn a_half_present_recovery_section_is_refused() {
        let mut h = with_secrets(true);
        h.recovery_guard_pub = None;
        // Encodes the recovery wrapping with an empty guard key: corrupt.
        assert!(VaultHeader::decode(&h.encode()).is_err());
    }

    #[test]
    fn a_truncated_recovery_section_is_refused() {
        // Half a recovery blob is not a vault with no recovery key; it is a
        // corrupt header, and guessing which would be the wrong instinct.
        let mut bytes = with_recovery().encode();
        bytes.pop();
        assert!(VaultHeader::decode(&bytes).is_err());
    }

    #[test]
    fn below_floor_rejected_at_decode() {
        let mut h = sample();
        h.kdf.iterations = 1;
        assert_eq!(VaultHeader::decode(&h.encode()).unwrap_err(), VaultError::KdfBelowFloor);
    }

    #[test]
    fn absurd_params_rejected_before_derivation() {
        let mut h = sample();
        h.kdf.mem_kib = 3 * 1024 * 1024;
        assert_eq!(VaultHeader::decode(&h.encode()).unwrap_err(), VaultError::KdfAboveCeiling);
    }
}
