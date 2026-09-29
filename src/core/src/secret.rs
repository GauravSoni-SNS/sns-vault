#![forbid(unsafe_code)]
//! `SecretKey` — the only type in which a 32-byte key may be held (Part VIII §2).
//!
//! Deliberately *missing* traits:
//!
//! | Trait | Why it is absent |
//! |---|---|
//! | `Clone` / `Copy` | A copy is a second buffer that some other code owns and forgets to wipe. `Zeroizing<[u8; 32]>` is `Clone`, which is exactly the hazard this type removes. |
//! | `Debug` (derived) | A derived `Debug` prints the key into any log, panic message or test failure. The manual impl prints `[redacted]`. |
//! | `Serialize` / `Deserialize` | A key must never be encoded into anything. |
//! | `PartialEq` | Comparison of secrets should be constant-time and is not needed here. |
//!
//! The bytes live in a `Box` so their address is stable, which is what makes page
//! locking meaningful: a key moved by the allocator would leave the old page
//! locked and the new one exposed.

use zeroize::Zeroize;

use crate::error::{Result, VaultError};
use crate::mem_lock::{self, LockStatus};
use crate::rng;

pub const KEY_LEN: usize = 32;

pub struct SecretKey {
    bytes: Box<[u8; KEY_LEN]>,
    lock_status: LockStatus,
}

impl SecretKey {
    fn from_box(mut bytes: Box<[u8; KEY_LEN]>) -> Self {
        let lock_status = mem_lock::lock(bytes.as_mut_ptr(), KEY_LEN);
        Self { bytes, lock_status }
    }

    /// All-zero key, to be filled by a derivation routine via [`Self::as_mut_bytes`].
    pub fn zeroed() -> Self {
        Self::from_box(Box::new([0u8; KEY_LEN]))
    }

    /// Fresh key from the OS CSPRNG.
    pub fn random() -> Result<Self> {
        let mut k = Self::zeroed();
        rng::fill(k.as_mut_bytes())?;
        Ok(k)
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != KEY_LEN {
            return Err(VaultError::Malformed("key length"));
        }
        let mut k = Self::zeroed();
        k.as_mut_bytes().copy_from_slice(bytes);
        Ok(k)
    }

    /// Borrow the raw bytes. Named `expose` so that every use site reads as a
    /// deliberate act and is easy to grep for in review.
    pub fn expose(&self) -> &[u8; KEY_LEN] {
        &self.bytes
    }

    pub fn as_mut_bytes(&mut self) -> &mut [u8; KEY_LEN] {
        &mut self.bytes
    }

    /// Whether this key's page could be pinned out of swap on this platform.
    /// `Unsupported` in the browser — see [`crate::mem_lock`].
    pub fn lock_status(&self) -> LockStatus {
        self.lock_status
    }

    /// Wipe now, without waiting for the drop. Used by the lock sequence so that
    /// key lifetime is bounded by the lock, not by when the allocator gets round to it.
    pub fn wipe(&mut self) {
        self.bytes.zeroize();
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
        mem_lock::unlock(self.bytes.as_mut_ptr(), KEY_LEN);
    }
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretKey([redacted])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_keys_are_distinct_and_non_zero() {
        let a = SecretKey::random().unwrap();
        let b = SecretKey::random().unwrap();
        assert_ne!(a.expose(), b.expose());
        assert_ne!(a.expose(), &[0u8; KEY_LEN]);
    }

    #[test]
    fn wipe_clears_the_bytes() {
        let mut k = SecretKey::from_slice(&[0xab; KEY_LEN]).unwrap();
        assert_eq!(k.expose()[0], 0xab);
        k.wipe();
        assert_eq!(k.expose(), &[0u8; KEY_LEN]);
    }

    #[test]
    fn debug_is_redacted() {
        let k = SecretKey::from_slice(&[0xcd; KEY_LEN]).unwrap();
        let rendered = format!("{k:?}");
        assert_eq!(rendered, "SecretKey([redacted])");
        assert!(!rendered.contains("cd"));
    }

    #[test]
    fn wrong_length_rejected() {
        assert!(SecretKey::from_slice(&[0u8; 31]).is_err());
        assert!(SecretKey::from_slice(&[0u8; 33]).is_err());
    }

    /// `Clone`/`Copy` must never be added to `SecretKey`. That cannot be asserted
    /// from inside this file (an `include_str!` check matches its own literals),
    /// so it is enforced by `src/app/scripts/check-hygiene.mjs`, which runs in CI.
    #[test]
    fn zeroed_key_starts_empty() {
        assert_eq!(SecretKey::zeroed().expose(), &[0u8; KEY_LEN]);
    }
}
