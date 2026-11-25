#![forbid(unsafe_code)]
//! Key derivation (Part II §2, §3).
//!
//! passphrase ──NFKC──► Argon2id(salt, params) ──► MK ──HKDF──► KEK
//! VEK ──HKDF──► RecordKey (and, at later levels, FileKEK, IndexKey, MetaKey, ...)

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::secret::SecretKey;

use crate::error::{Result, VaultError};

pub const KDF_ALG_ARGON2ID: u8 = 1;
pub const KEY_LEN: usize = 32;
pub const SALT_LEN: usize = 16;
pub const MIN_PASSPHRASE_CHARS: usize = 12;

/// Every key in the hierarchy is a [`SecretKey`]: no Clone, no Debug, no
/// serialization, page-locked where the platform allows, wiped on drop.
pub type Key = SecretKey;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub mem_kib: u32,
    pub iterations: u32,
    pub parallelism: u8,
}

impl KdfParams {
    /// Default for desktop-class hardware (Part II §3).
    pub const DESKTOP_2026: Self = Self { mem_kib: 256 * 1024, iterations: 3, parallelism: 4 };
    /// Default for phones and low-memory browsers.
    pub const MOBILE_2026: Self = Self { mem_kib: 64 * 1024, iterations: 4, parallelism: 2 };
    /// Absolute floor. Anything below is refused, never "upgraded later".
    pub const FLOOR: Self = Self { mem_kib: 64 * 1024, iterations: 3, parallelism: 1 };
    /// Sanity ceiling. Not a security bound — it stops a malicious or corrupt header
    /// from making the client try to allocate gigabytes or spin for an hour.
    pub const CEILING: Self = Self { mem_kib: 2 * 1024 * 1024, iterations: 64, parallelism: 16 };

    pub fn validate(&self) -> Result<()> {
        if self.mem_kib < Self::FLOOR.mem_kib
            || self.iterations < Self::FLOOR.iterations
            || self.parallelism < Self::FLOOR.parallelism
        {
            return Err(VaultError::KdfBelowFloor);
        }
        if self.mem_kib > Self::CEILING.mem_kib
            || self.iterations > Self::CEILING.iterations
            || self.parallelism > Self::CEILING.parallelism
        {
            return Err(VaultError::KdfAboveCeiling);
        }
        Ok(())
    }

    /// True when these params are weaker than the current default and should be
    /// re-derived on the next successful unlock.
    pub fn below(&self, target: &Self) -> bool {
        self.mem_kib < target.mem_kib || self.iterations < target.iterations
    }
}

/// UTF-8 decode, NFKC-normalize, and apply the minimum-length policy.
///
/// No maximum length, no composition rules, no truncation (Part II §3).
/// L1 enforces only the 12-character minimum; the entropy estimate arrives with
/// the onboarding UI at a later level.
pub fn normalize_passphrase(raw: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let s = core::str::from_utf8(raw).map_err(|_| VaultError::InvalidInput("passphrase is not UTF-8"))?;
    let normalized: Zeroizing<String> = Zeroizing::new(s.nfkc().collect());
    if normalized.chars().count() < MIN_PASSPHRASE_CHARS {
        return Err(VaultError::WeakPassphrase);
    }
    Ok(Zeroizing::new(normalized.as_bytes().to_vec()))
}

/// Argon2id → Master Key. `passphrase` must already be normalized.
pub fn master_key(passphrase: &[u8], salt: &[u8; SALT_LEN], p: &KdfParams) -> Result<Key> {
    p.validate()?;
    let params = Params::new(p.mem_kib, p.iterations, u32::from(p.parallelism), Some(KEY_LEN))
        .map_err(|_| VaultError::InvalidInput("argon2 parameters"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = SecretKey::zeroed();
    argon
        .hash_password_into(passphrase, salt, out.as_mut_bytes())
        .map_err(|_| VaultError::InvalidInput("argon2 derivation"))?;
    Ok(out)
}

/// HKDF-SHA-256 subkey derivation (Part II §2):
///
/// ```text
/// PRK    = HKDF-Extract(salt = vault_id, IKM = parent)
/// subkey = HKDF-Expand(PRK, info = label || 0x00 || u16_be(key_generation), L = 32)
/// ```
///
/// `key_generation` is bound into every derivation so a VEK rotation yields an
/// entirely disjoint subkey set.
pub fn subkey(parent: &SecretKey, vault_id: &[u8; 16], label: &str, key_generation: u16) -> Result<Key> {
    let hk = Hkdf::<Sha256>::new(Some(vault_id), parent.expose());
    let mut info = Vec::with_capacity(label.len() + 3);
    info.extend_from_slice(label.as_bytes());
    info.push(0x00);
    info.extend_from_slice(&key_generation.to_be_bytes());
    let mut out = SecretKey::zeroed();
    hk.expand(&info, out.as_mut_bytes()).map_err(|_| VaultError::InvalidInput("hkdf length"))?;
    Ok(out)
}

pub mod labels {
    pub const KEK: &str = "sns_vault/v1/kek";
    pub const RECORD: &str = "sns_vault/v1/record";
    pub const FILE_KEK: &str = "sns_vault/v1/filekek";
    pub const INDEX: &str = "sns_vault/v1/index";
    pub const META: &str = "sns_vault/v1/meta";
    pub const MANIFEST: &str = "sns_vault/v1/manifest";
    /// Seals an `sns-backup/1` container. Separate from KEK so that an identical
    /// passphrase and salt still give a different key.
    pub const BACKUP: &str = "sns_vault/v1/backup";
    /// Wraps the vault's identity key and guard key in the header.
    pub const SECRETS: &str = "sns_vault/v1/vault-secrets";
    /// Encrypts device names in the roster, so the server never learns them.
    pub const DEVICE_NAMES: &str = "sns_vault/v1/device-names";
    pub const LOCAL_SETTINGS: &str = "sns_vault/v1/local-settings";
    /// The X25519 secret others seal shared-vault keys to. From the guard key,
    /// so every device that opens the vault has the same one, and it survives a
    /// vault-key rotation (which re-seals the guard key, not replaces it).
    pub const SHARING: &str = "sns_vault/v1/sharing";
    /// Prefix; the device id is appended, so each device gets its own key.
    pub const DEVICE: &str = "sns_vault/v1/device";
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;

    /// AT-34 — RFC 9106 §5.3 Argon2id test vector, run against the primitive
    /// directly (its parameters are deliberately below our vault floor).
    #[test]
    fn argon2id_rfc9106_vector() {
        // RFC 9106: m=32 KiB, t=3, p=4, password 32×0x01, salt 16×0x02,
        // secret 8×0x03, associated data 12×0x04.
        let secret = [0x03u8; 8];
        let mut out = [0u8; 32];
        let params = argon2::ParamsBuilder::new()
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .output_len(32)
            .data(argon2::AssociatedData::new(&[0x04u8; 12]).unwrap())
            .build()
            .unwrap();
        let argon = Argon2::new_with_secret(&secret, Algorithm::Argon2id, Version::V0x13, params).unwrap();
        argon.hash_password_into(&[0x01u8; 32], &[0x02u8; 16], &mut out).unwrap();
        assert_eq!(out, hex!("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"));
    }

    /// AT-34 — RFC 5869 Appendix A.1 HKDF-SHA-256 test case 1.
    #[test]
    fn hkdf_rfc5869_case1() {
        let ikm = hex!("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let salt = hex!("000102030405060708090a0b0c");
        let info = hex!("f0f1f2f3f4f5f6f7f8f9");
        let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
        let mut okm = [0u8; 42];
        hk.expand(&info, &mut okm).unwrap();
        assert_eq!(
            okm,
            hex!("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
        );
    }

    #[test]
    fn floor_and_ceiling_enforced() {
        assert!(KdfParams::FLOOR.validate().is_ok());
        assert!(KdfParams::DESKTOP_2026.validate().is_ok());
        assert!(KdfParams::MOBILE_2026.validate().is_ok());
        let mut p = KdfParams::FLOOR;
        p.mem_kib -= 1;
        assert_eq!(p.validate(), Err(VaultError::KdfBelowFloor));
        let mut p = KdfParams::FLOOR;
        p.iterations = 2;
        assert_eq!(p.validate(), Err(VaultError::KdfBelowFloor));
        let mut p = KdfParams::FLOOR;
        p.parallelism = 0;
        assert_eq!(p.validate(), Err(VaultError::KdfBelowFloor));
        let mut p = KdfParams::DESKTOP_2026;
        p.mem_kib = u32::MAX;
        assert_eq!(p.validate(), Err(VaultError::KdfAboveCeiling));
        // master_key refuses too — there is no path around the floor.
        let mut weak = KdfParams::FLOOR;
        weak.iterations = 1;
        assert_eq!(master_key(b"x", &[0; 16], &weak).unwrap_err(), VaultError::KdfBelowFloor);
    }

    #[test]
    fn passphrase_policy_and_nfkc() {
        assert_eq!(normalize_passphrase(b"short").unwrap_err(), VaultError::WeakPassphrase);
        assert_eq!(normalize_passphrase(&[0xff, 0xfe]).unwrap_err(), VaultError::InvalidInput("passphrase is not UTF-8"));
        // U+FB01 LATIN SMALL LIGATURE FI normalizes to "fi" under NFKC, so both
        // spellings must derive the same key on every platform.
        let a = normalize_passphrase("con\u{FB01}dential-horse".as_bytes()).unwrap();
        let b = normalize_passphrase("confidential-horse".as_bytes()).unwrap();
        assert_eq!(*a, *b);
    }

    #[test]
    fn subkeys_are_domain_separated() {
        let parent = SecretKey::from_slice(&[7u8; 32]).unwrap();
        let v = [9u8; 16];
        let a = subkey(&parent, &v, labels::RECORD, 1).unwrap();
        assert_ne!(a.expose(), subkey(&parent, &v, labels::KEK, 1).unwrap().expose(), "label not bound");
        assert_ne!(a.expose(), subkey(&parent, &v, labels::RECORD, 2).unwrap().expose(), "generation not bound");
        assert_ne!(a.expose(), subkey(&parent, &[8u8; 16], labels::RECORD, 1).unwrap().expose(), "vault_id not bound");
        assert_eq!(a.expose(), subkey(&parent, &v, labels::RECORD, 1).unwrap().expose(), "not deterministic");
    }
}
