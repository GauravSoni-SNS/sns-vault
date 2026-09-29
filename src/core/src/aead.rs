#![forbid(unsafe_code)]
//! XChaCha20-Poly1305 (Part II §1, §5).
//!
//! 192-bit random nonces — collision-safe without counter state, which matters
//! for a vault that gets restored from backups and synced across devices.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::error::{Result, VaultError};
use crate::rng;

pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
/// `cipher_id` recorded in every envelope.
pub const CIPHER_XCHACHA20_POLY1305: u64 = 1;

/// Encrypt with a fresh CSPRNG nonce. There is deliberately no API that accepts a
/// caller-chosen nonce: nonce reuse is impossible to express, not merely discouraged.
pub fn seal(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<([u8; NONCE_LEN], Vec<u8>)> {
    let nonce: [u8; NONCE_LEN] = rng::array()?;
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad })
        .map_err(|_| VaultError::InvalidInput("encryption"))?;
    Ok((nonce, ct))
}

/// Encrypt with a **caller-supplied** nonce. Restricted to STREAM chunks.
///
/// [`seal`] exists precisely so that nonce reuse cannot be expressed. STREAM is
/// the one construction that must choose its own nonce, because the nonce *is*
/// the chunk ordering (Part II §6):
///
/// ```text
/// nonce(i) = 19-byte random prefix || u32_be(chunk_index) || u8(is_final)
/// ```
///
/// Uniqueness holds because the content key is freshly generated per file, and
/// the prefix is freshly generated per file revision, so no (key, nonce) pair can
/// recur. Any other caller must use [`seal`].
pub fn seal_stream_chunk(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .encrypt(XNonce::from_slice(nonce), Payload { msg: plaintext, aad })
        .map_err(|_| VaultError::InvalidInput("encryption"))
}

/// Decrypt and verify. No plaintext byte is returned unless the tag verifies
/// over the ciphertext *and* the caller's expected AAD.
pub fn open(key: &[u8; 32], nonce: &[u8; NONCE_LEN], aad: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if ciphertext.len() < TAG_LEN {
        return Err(VaultError::Malformed("ciphertext shorter than tag"));
    }
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .decrypt(XNonce::from_slice(nonce), Payload { msg: ciphertext, aad })
        .map(Zeroizing::new)
        .map_err(|_| VaultError::AuthenticationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;

    /// AT-34 — draft-irtf-cfrg-xchacha-03 §A.3.1 AEAD_XChaCha20_Poly1305 vector.
    #[test]
    fn xchacha20poly1305_known_answer() {
        let key = hex!("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let nonce = hex!("404142434445464748494a4b4c4d4e4f5051525354555657");
        let aad = hex!("50515253c0c1c2c3c4c5c6c7");
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected = hex!(
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"
            "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"
            "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"
            "21f9664c97637da9768812f615c68b13b52e"
            "c0875924c1c7987947deafd8780acf49"
        );
        let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
        let ct = cipher
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: pt, aad: &aad })
            .unwrap();
        assert_eq!(ct, expected);
        let back = open(&key, &nonce, &aad, &ct).unwrap();
        assert_eq!(&back[..], &pt[..]);
    }

    /// AT-07 — flip every bit of ciphertext, tag and nonce in turn; every variant
    /// must fail and none may yield plaintext.
    #[test]
    fn every_single_bit_flip_fails() {
        let key = [0x42u8; 32];
        let aad = b"bound-context";
        let (nonce, ct) = seal(&key, aad, b"correct horse battery staple").unwrap();

        for i in 0..ct.len() * 8 {
            let mut bad = ct.clone();
            bad[i / 8] ^= 1 << (i % 8);
            assert_eq!(open(&key, &nonce, aad, &bad).unwrap_err(), VaultError::AuthenticationFailed);
        }
        for i in 0..NONCE_LEN * 8 {
            let mut bad = nonce;
            bad[i / 8] ^= 1 << (i % 8);
            assert_eq!(open(&key, &bad, aad, &ct).unwrap_err(), VaultError::AuthenticationFailed);
        }
        for i in 0..aad.len() * 8 {
            let mut bad = aad.to_vec();
            bad[i / 8] ^= 1 << (i % 8);
            assert_eq!(open(&key, &nonce, &bad, &ct).unwrap_err(), VaultError::AuthenticationFailed);
        }
        assert!(open(&key, &nonce, aad, &ct).is_ok());
    }

    #[test]
    fn wrong_key_and_truncation_fail() {
        let (nonce, ct) = seal(&[1u8; 32], b"a", b"secret").unwrap();
        assert_eq!(open(&[2u8; 32], &nonce, b"a", &ct).unwrap_err(), VaultError::AuthenticationFailed);
        assert_eq!(open(&[1u8; 32], &nonce, b"a", &ct[..ct.len() - 1]).unwrap_err(), VaultError::AuthenticationFailed);
        assert!(matches!(open(&[1u8; 32], &nonce, b"a", &ct[..5]), Err(VaultError::Malformed(_))));
    }

    /// AT-35 — nonce uniqueness. 10^6 by default; 10^7 under `--ignored` in CI.
    #[test]
    fn nonces_do_not_collide_1e6() {
        nonce_uniqueness(1_000_000);
    }

    #[test]
    #[ignore = "AT-35 full run: cargo test --release -- --ignored"]
    fn nonces_do_not_collide_1e7() {
        nonce_uniqueness(10_000_000);
    }

    fn nonce_uniqueness(n: usize) {
        let mut seen = std::collections::HashSet::with_capacity(n);
        for _ in 0..n {
            let nonce: [u8; NONCE_LEN] = rng::array().unwrap();
            assert!(seen.insert(nonce), "nonce collision");
        }
    }
}
