#![forbid(unsafe_code)]
//! Sealed messages between devices, for the guardian relay (Part IX §3).
//!
//! ```text
//! eph               = fresh X25519 key pair, per message
//! shared            = X25519(eph_priv, recipient_pub)
//! key               = HKDF-SHA-256(ikm = shared, salt = eph_pub || recipient_pub,
//!                                  info = "sns_vault/v1/seal" || context)
//! sealed            = eph_pub (32) || nonce (24) || XChaCha20-Poly1305(key, msg, aad = context)
//! ```
//!
//! This is the HPKE base-mode shape with the primitives this project already
//! uses. The relay sees opaque bytes; only the holder of the recipient's X25519
//! private key can open a message, and `context` binds each message to its
//! purpose so a sealed request cannot be replayed as a sealed response.
//!
//! Sealing provides confidentiality and integrity **to the recipient**. It does
//! not say who sent the message — anyone can seal to a public key. Authorship is
//! established separately by a device signature inside the sealed payload, which
//! the recipient checks against a roster it trusts.

use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::aead::{self, NONCE_LEN};
use crate::device::{self, DeviceKeys};
use crate::error::{Result, VaultError};
use crate::rng;

const INFO_PREFIX: &[u8] = b"sns_vault/v1/seal";
const OVERHEAD: usize = 32 + NONCE_LEN + aead::TAG_LEN;
/// Relay messages are small; this bounds what a hostile relay can make a device
/// allocate and decrypt.
pub const MAX_SEALED: usize = 64 * 1024;

fn derive(shared: &[u8; 32], eph_pub: &[u8; 32], recipient_pub: &[u8; 32], context: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(eph_pub);
    salt[32..].copy_from_slice(recipient_pub);
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared);
    let mut info = Vec::with_capacity(INFO_PREFIX.len() + context.len());
    info.extend_from_slice(INFO_PREFIX);
    info.extend_from_slice(context);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(&info, out.as_mut()).map_err(|_| VaultError::InvalidInput("hkdf length"))?;
    Ok(out)
}

pub fn seal(recipient_pub: &[u8; 32], context: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    let mut eph_bytes = Zeroizing::new([0u8; 32]);
    rng::fill(eph_bytes.as_mut())?;
    let eph = StaticSecret::from(*eph_bytes);
    eph_bytes.zeroize();
    let eph_pub = PublicKey::from(&eph).to_bytes();

    let shared = device::dh(&eph, recipient_pub)?;
    let key = derive(&shared, &eph_pub, recipient_pub, context)?;
    let (nonce, ct) = aead::seal(&key, context, msg)?;

    let mut out = Vec::with_capacity(OVERHEAD + msg.len());
    out.extend_from_slice(&eph_pub);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// [`open`] for a recipient holding a bare X25519 secret rather than a device's
/// keys — a person's sharing key ([`crate::shared`]).
pub fn open_with_secret(secret: &StaticSecret, context: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if sealed.len() < OVERHEAD || sealed.len() > MAX_SEALED {
        return Err(VaultError::Malformed("sealed message length"));
    }
    let mut eph_pub = [0u8; 32];
    eph_pub.copy_from_slice(&sealed[..32]);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&sealed[32..32 + NONCE_LEN]);
    let shared = device::dh(secret, &eph_pub)?;
    let key = derive(&shared, &eph_pub, &PublicKey::from(secret).to_bytes(), context)?;
    aead::open(&key, &nonce, context, &sealed[32 + NONCE_LEN..])
}

pub fn open(recipient: &DeviceKeys, context: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if sealed.len() < OVERHEAD || sealed.len() > MAX_SEALED {
        return Err(VaultError::Malformed("sealed message length"));
    }
    let mut eph_pub = [0u8; 32];
    eph_pub.copy_from_slice(&sealed[..32]);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&sealed[32..32 + NONCE_LEN]);

    let shared = recipient.dh(&eph_pub)?;
    let key = derive(&shared, &eph_pub, &recipient.dh_public(), context)?;
    aead::open(&key, &nonce, context, &sealed[32 + NONCE_LEN..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_recipient_can_open_it() {
        let alice = DeviceKeys::generate().unwrap();
        let eve = DeviceKeys::generate().unwrap();
        let sealed = seal(&alice.dh_public(), b"SNSV-TEST", b"for alice").unwrap();
        assert_eq!(&*open(&alice, b"SNSV-TEST", &sealed).unwrap(), b"for alice");
        assert!(open(&eve, b"SNSV-TEST", &sealed).is_err());
    }

    #[test]
    fn a_message_is_bound_to_its_context() {
        let alice = DeviceKeys::generate().unwrap();
        let sealed = seal(&alice.dh_public(), b"SNSV-REQUEST", b"x").unwrap();
        assert!(open(&alice, b"SNSV-RESPONSE", &sealed).is_err(), "a request opened as a response");
    }

    #[test]
    fn tampering_is_detected() {
        let alice = DeviceKeys::generate().unwrap();
        let mut sealed = seal(&alice.dh_public(), b"C", b"payload").unwrap();
        let last = sealed.len() - 1;
        sealed[last] ^= 1;
        assert!(open(&alice, b"C", &sealed).is_err());
        let mut swapped = seal(&alice.dh_public(), b"C", b"payload").unwrap();
        swapped[0] ^= 1; // the ephemeral key
        assert!(open(&alice, b"C", &swapped).is_err());
    }

    #[test]
    fn the_relay_learns_nothing_from_the_bytes() {
        let alice = DeviceKeys::generate().unwrap();
        let secret = b"Chase Bank - personal";
        let sealed = seal(&alice.dh_public(), b"C", secret).unwrap();
        assert!(!sealed.windows(secret.len()).any(|w| w == secret));
        // And two seals of the same message look unrelated.
        assert_ne!(sealed, seal(&alice.dh_public(), b"C", secret).unwrap());
    }

    #[test]
    fn a_low_order_ephemeral_key_is_refused() {
        let alice = DeviceKeys::generate().unwrap();
        let mut sealed = seal(&alice.dh_public(), b"C", b"x").unwrap();
        sealed[..32].copy_from_slice(&[0u8; 32]);
        assert!(open(&alice, b"C", &sealed).is_err());
    }
}
