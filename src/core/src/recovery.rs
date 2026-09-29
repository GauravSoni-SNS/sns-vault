#![forbid(unsafe_code)]
//! The recovery key (Part V §2, §3).
//!
//! > A recovery mechanism that the operator can invoke is not recovery. It is a
//! > backdoor with a friendly name.
//!
//! So this one cannot be invoked by anybody but the person holding 24 words that
//! were generated on their device and never transmitted. The server stores
//! `wrapped_vek_recovery` and a salt, and neither is of any use without the key.
//!
//! ```text
//! RK          = 32 bytes from the OS CSPRNG, at vault creation, on the client
//! RecoveryKEK = HKDF-SHA-256(IKM = RK, salt = salt_recovery,
//!                            info = "sns_vault/v1/recovery" || u16_be(key_generation))
//! wrapped     = XChaCha20-Poly1305(RecoveryKEK, VEK, AAD(0x07))
//! ```
//!
//! **No Argon2id here, deliberately.** The recovery key already carries 256 bits
//! from a CSPRNG. A slow KDF would cost the user seconds and cost an attacker
//! nothing they could not skip by attacking the passphrase instead. The rule that
//! makes this safe is the one immediately below it: the key is never chosen by a
//! human. The moment it is, the entropy assumption collapses and the slow KDF
//! becomes mandatory — which is why custom recovery phrases are not supported and
//! must not be added.
//!
//! **What using it costs, by design.** Recovery is not a quiet side door into an
//! unchanged vault. Unwrapping with the recovery key forces a new passphrase, a
//! VEK rotation, a new recovery key, and a device-roster reset — a loud re-keying
//! every other device sees. The reasoning is in Part V §3: if the recovery key
//! was used, it may have been used *because it was exposed*.

use bip39::Mnemonic;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::aead::{self, NONCE_LEN};
use crate::error::{Result, VaultError};
use crate::kdf::{Key, SALT_LEN};
use crate::rng;
use crate::secret::SecretKey;
use crate::{aad, kdf};

pub const RECOVERY_KEY_LEN: usize = 32;
/// 32 bytes of entropy renders as 24 BIP-39 words.
pub const RECOVERY_WORDS: usize = 24;
pub const WRAPPED_VEK_RECOVERY_LEN: usize = 32 + aead::TAG_LEN;

const HKDF_INFO_PREFIX: &[u8] = b"sns_vault/v1/recovery";

/// A recovery key in memory.
///
/// Same discipline as every other key type here: no `Clone`, no derived `Debug`,
/// no serialization, wiped on drop. The words are produced on request and the
/// caller is expected to drop them just as fast — there is no accessor that
/// hands out the raw bytes.
pub struct RecoveryKey {
    bytes: Zeroizing<[u8; RECOVERY_KEY_LEN]>,
}

impl core::fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RecoveryKey").field("bytes", &"<redacted>").finish()
    }
}

impl RecoveryKey {
    /// Fresh key from the OS CSPRNG. There is no other constructor from entropy:
    /// a caller cannot supply its own bytes, so it cannot supply weak ones.
    pub fn generate() -> Result<Self> {
        let mut bytes = Zeroizing::new([0u8; RECOVERY_KEY_LEN]);
        rng::fill(bytes.as_mut())?;
        Ok(Self { bytes })
    }

    /// Render as 24 BIP-39 English words.
    ///
    /// The wordlist comes from the `bip39` crate rather than being typed out
    /// here. A single wrong word in a hand-copied list would make vaults
    /// permanently unrecoverable, and the mistake would not show up until
    /// somebody needed their key.
    pub fn to_words(&self) -> Result<Zeroizing<String>> {
        let m = Mnemonic::from_entropy(self.bytes.as_ref())
            .map_err(|_| VaultError::InvalidInput("recovery key entropy"))?;
        Ok(Zeroizing::new(m.to_string()))
    }

    /// Parse 24 words back into a key, checksum verified.
    ///
    /// Whitespace and case are normalized, because the alternative is a person
    /// with the correct key being told it is wrong. The checksum is what
    /// distinguishes a typo from a wrong key, and it is checked locally — before
    /// any network call, so a mistyped key never becomes a request the server can
    /// count.
    pub fn from_words(input: &str) -> Result<Self> {
        let normalized: Zeroizing<String> =
            Zeroizing::new(input.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase());
        let count = normalized.split_whitespace().count();
        if count != RECOVERY_WORDS {
            return Err(VaultError::InvalidInput("a recovery key is 24 words"));
        }
        let m = Mnemonic::parse_normalized(&normalized)
            .map_err(|_| VaultError::InvalidInput("that is not a valid recovery key"))?;

        let (entropy, len) = m.to_entropy_array();
        if len != RECOVERY_KEY_LEN {
            return Err(VaultError::InvalidInput("a recovery key is 24 words"));
        }
        let mut bytes = Zeroizing::new([0u8; RECOVERY_KEY_LEN]);
        bytes.copy_from_slice(&entropy[..RECOVERY_KEY_LEN]);
        // `to_entropy_array` returns a fixed buffer by value; wipe the unused copy.
        let mut entropy = entropy;
        entropy.zeroize();
        Ok(Self { bytes })
    }

    /// The word at `index`, for the onboarding verification prompt.
    ///
    /// Asking the user to type three words back is not friction for its own
    /// sake: an unverified recovery key is statistically an absent one.
    pub fn word(&self, index: usize) -> Result<Zeroizing<String>> {
        let words = self.to_words()?;
        words
            .split_whitespace()
            .nth(index)
            .map(|w| Zeroizing::new(w.to_owned()))
            .ok_or(VaultError::InvalidInput("word index"))
    }

    /// The recovery key's X25519 pair, for its role as the guardian of last
    /// resort (Part IX §5).
    ///
    /// Derived, never stored: the private half exists only while someone has
    /// the 24 words typed in. The public half goes in the vault header so that
    /// every guarded item can also be wrapped to it.
    pub fn guard_keys(&self) -> Result<(x25519_dalek::StaticSecret, [u8; 32])> {
        let hk = Hkdf::<Sha256>::new(Some(b"sns_vault/v1/recovery-guard"), self.bytes.as_ref());
        let mut seed = Zeroizing::new([0u8; 32]);
        hk.expand(b"x25519", seed.as_mut()).map_err(|_| VaultError::InvalidInput("hkdf length"))?;
        let secret = x25519_dalek::StaticSecret::from(*seed);
        let public = x25519_dalek::PublicKey::from(&secret).to_bytes();
        Ok((secret, public))
    }

    fn kek(&self, salt: &[u8; SALT_LEN], key_generation: u16) -> Result<Key> {
        let hk = Hkdf::<Sha256>::new(Some(salt), self.bytes.as_ref());
        let mut info = Vec::with_capacity(HKDF_INFO_PREFIX.len() + 2);
        info.extend_from_slice(HKDF_INFO_PREFIX);
        info.extend_from_slice(&key_generation.to_be_bytes());
        let mut out = SecretKey::zeroed();
        hk.expand(&info, out.as_mut_bytes()).map_err(|_| VaultError::InvalidInput("hkdf length"))?;
        Ok(out)
    }
}

/// Everything the header needs to store so the VEK can be recovered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryBlob {
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
    pub wrapped: [u8; WRAPPED_VEK_RECOVERY_LEN],
}

/// Wrap the VEK under a recovery key.
pub fn wrap(
    rk: &RecoveryKey,
    vek: &Key,
    vault_id: &[u8; 16],
    key_generation: u16,
    kdf_params: &kdf::KdfParams,
) -> Result<RecoveryBlob> {
    let mut salt = [0u8; SALT_LEN];
    rng::fill(&mut salt)?;
    let kek = rk.kek(&salt, key_generation)?;
    let aad = aad::wrapped_vek_recovery(vault_id, key_generation, kdf_params);
    let mut key = [0u8; kdf::KEY_LEN];
    key.copy_from_slice(kek.expose());
    let (nonce, ciphertext) = aead::seal(&key, &aad, vek.expose())?;
    key.zeroize();

    if ciphertext.len() != WRAPPED_VEK_RECOVERY_LEN {
        return Err(VaultError::Malformed("wrapped recovery length"));
    }
    let mut wrapped = [0u8; WRAPPED_VEK_RECOVERY_LEN];
    wrapped.copy_from_slice(&ciphertext);
    Ok(RecoveryBlob { salt, nonce, wrapped })
}

/// Unwrap the VEK with a recovery key.
///
/// A failure here is indistinguishable from a wrong key by design — the AEAD tag
/// either verifies or it does not, and there is no partial answer to leak.
pub fn unwrap(
    rk: &RecoveryKey,
    blob: &RecoveryBlob,
    vault_id: &[u8; 16],
    key_generation: u16,
    kdf_params: &kdf::KdfParams,
) -> Result<Key> {
    let kek = rk.kek(&blob.salt, key_generation)?;
    let aad = aad::wrapped_vek_recovery(vault_id, key_generation, kdf_params);
    let mut key = [0u8; kdf::KEY_LEN];
    key.copy_from_slice(kek.expose());
    let plain = aead::open(&key, &blob.nonce, &aad, &blob.wrapped);
    key.zeroize();
    let plain = plain?;
    if plain.len() != kdf::KEY_LEN {
        return Err(VaultError::Malformed("recovered key length"));
    }
    SecretKey::from_slice(&plain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdf::KdfParams;

    const VAULT: [u8; 16] = [9u8; 16];

    fn vek() -> Key {
        SecretKey::from_slice(&[7u8; 32]).unwrap()
    }

    #[test]
    fn a_key_round_trips_through_its_words() {
        let rk = RecoveryKey::generate().unwrap();
        let words = rk.to_words().unwrap();
        assert_eq!(words.split_whitespace().count(), RECOVERY_WORDS);

        let back = RecoveryKey::from_words(&words).unwrap();
        assert_eq!(back.to_words().unwrap().as_str(), words.as_str());
    }

    #[test]
    fn the_words_are_forgiving_about_spacing_and_case() {
        let rk = RecoveryKey::generate().unwrap();
        let words = rk.to_words().unwrap();
        let messy = format!("  {}  ", words.to_uppercase().replace(' ', "\n  "));
        // Someone reading 24 words off paper must not be told they are wrong
        // because of a line break.
        assert_eq!(RecoveryKey::from_words(&messy).unwrap().to_words().unwrap().as_str(), words.as_str());
    }

    #[test]
    fn a_typo_is_caught_by_the_checksum_before_anything_else_happens() {
        let rk = RecoveryKey::generate().unwrap();
        let words = rk.to_words().unwrap();
        let mut parts: Vec<&str> = words.split_whitespace().collect();
        // Swap two words: still all valid words, still 24 of them, wrong checksum.
        parts.swap(0, 1);
        let swapped = parts.join(" ");
        if swapped != words.as_str() {
            assert!(RecoveryKey::from_words(&swapped).is_err(), "a transposition passed the checksum");
        }

        assert!(RecoveryKey::from_words("not even words").is_err());
        assert!(RecoveryKey::from_words(&parts[..12].join(" ")).is_err(), "12 words accepted");
    }

    #[test]
    fn unwraps_the_vek_it_wrapped() {
        let rk = RecoveryKey::generate().unwrap();
        let p = KdfParams::FLOOR;
        let blob = wrap(&rk, &vek(), &VAULT, 1, &p).unwrap();
        let out = unwrap(&rk, &blob, &VAULT, 1, &p).unwrap();
        assert_eq!(out.expose(), vek().expose());
    }

    #[test]
    fn another_recovery_key_does_not_open_it() {
        let p = KdfParams::FLOOR;
        let blob = wrap(&RecoveryKey::generate().unwrap(), &vek(), &VAULT, 1, &p).unwrap();
        assert_eq!(
            unwrap(&RecoveryKey::generate().unwrap(), &blob, &VAULT, 1, &p).unwrap_err(),
            VaultError::AuthenticationFailed,
        );
    }

    /// Everything bound into the AAD must actually be bound: a store that alters
    /// any of it has to make the unwrap fail, not succeed with different meaning.
    #[test]
    fn the_context_is_bound_into_the_wrapping() {
        let rk = RecoveryKey::generate().unwrap();
        let p = KdfParams::FLOOR;
        let blob = wrap(&rk, &vek(), &VAULT, 1, &p).unwrap();

        assert!(unwrap(&rk, &blob, &[1u8; 16], 1, &p).is_err(), "vault id not bound");
        assert!(unwrap(&rk, &blob, &VAULT, 2, &p).is_err(), "key generation not bound");
        let mut weaker = p;
        weaker.mem_kib *= 2;
        assert!(unwrap(&rk, &blob, &VAULT, 1, &weaker).is_err(), "kdf parameters not bound");

        let mut tampered = blob.clone();
        tampered.wrapped[0] ^= 1;
        assert!(unwrap(&rk, &tampered, &VAULT, 1, &p).is_err(), "ciphertext not authenticated");
        let mut moved = blob.clone();
        moved.salt[0] ^= 1;
        assert!(unwrap(&rk, &moved, &VAULT, 1, &p).is_err(), "salt not bound through the KEK");
    }

    /// A rotation must make the old wrapped blob useless even to the same key,
    /// because `key_generation` is in the HKDF info *and* in the AAD.
    #[test]
    fn a_generation_bump_retires_the_old_wrapping() {
        let rk = RecoveryKey::generate().unwrap();
        let p = KdfParams::FLOOR;
        let g1 = wrap(&rk, &vek(), &VAULT, 1, &p).unwrap();
        let g2 = wrap(&rk, &vek(), &VAULT, 2, &p).unwrap();
        assert!(unwrap(&rk, &g1, &VAULT, 2, &p).is_err());
        assert!(unwrap(&rk, &g2, &VAULT, 1, &p).is_err());
    }

    #[test]
    fn two_generated_keys_are_not_the_same_key() {
        let a = RecoveryKey::generate().unwrap();
        let b = RecoveryKey::generate().unwrap();
        assert_ne!(a.to_words().unwrap().as_str(), b.to_words().unwrap().as_str());
    }

    #[test]
    fn individual_words_can_be_quoted_for_verification() {
        let rk = RecoveryKey::generate().unwrap();
        let words = rk.to_words().unwrap();
        let expected: Vec<&str> = words.split_whitespace().collect();
        for i in [0usize, 7, 23] {
            assert_eq!(rk.word(i).unwrap().as_str(), expected[i]);
        }
        assert!(rk.word(24).is_err());
    }

    /// The type must not be able to leak its bytes through the obvious routes.
    #[test]
    fn a_recovery_key_does_not_print_itself() {
        let rk = RecoveryKey::generate().unwrap();
        let shown = format!("{rk:?}");
        assert!(shown.contains("redacted"), "Debug printed something other than a redaction");
        let words = rk.to_words().unwrap();
        for word in words.split_whitespace().take(3) {
            assert!(!shown.contains(word), "Debug leaked part of the key");
        }
    }
}
