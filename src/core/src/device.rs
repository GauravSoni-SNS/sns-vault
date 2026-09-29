#![forbid(unsafe_code)]
//! Device identity and the short authentication string (Part III §4).
//!
//! ## Why device keys are no longer derived from the vault key
//!
//! At L6 each device's signing key was derived from the VEK. That was sufficient
//! for fork detection against a malicious server, and it was documented as a
//! concession: every device holding the VEK could sign as every other device, so
//! the roster recorded *enrolment*, never *authorship*.
//!
//! L7 makes the roster load-bearing. A guardian decides whether to release a key
//! by checking that the requester is an **approved** device in the signed roster.
//! If device keys still came from the VEK, anyone holding the passphrase could
//! mint any device's key, and the guardian's check would be a check of nothing.
//! So each device now generates its own keys at random, and keeps them.
//!
//! A device has two keys:
//!
//! * **Ed25519** — signs manifests' attestations, relay requests, approvals.
//! * **X25519** — receives sealed relay messages; for a guardian, the key its
//!   participation in every guarded decryption rests on.
//!
//! ## The SAS
//!
//! The specification computes the short authentication string over the two
//! devices' public keys. This computes it over each device's **fingerprint** —
//! BLAKE3 over *both* of its keys — so that a server substituting either the
//! signing key or the X25519 key produces a different string. A substituted
//! X25519 key is the more dangerous of the two, because it is what items are
//! wrapped to; the specification's version would not have caught it.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::error::{Result, VaultError};
use crate::rng;

pub const SEED_LEN: usize = 64;
pub const FINGERPRINT_LEN: usize = 32;
pub const SESSION_NONCE_LEN: usize = 16;

const FINGERPRINT_DOMAIN: &[u8] = b"sns_vault/v1/device-fingerprint";
const SAS_DOMAIN: &[u8] = b"sns_vault/v1/sas";

/// A device's private identity. No `Clone`, no derived `Debug`, no serialization;
/// the seed leaves only through [`DeviceKeys::seed`], for the caller to persist.
pub struct DeviceKeys {
    sign: SigningKey,
    dh: StaticSecret,
}

impl core::fmt::Debug for DeviceKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DeviceKeys").field("sign_public", &self.sign_public()).finish_non_exhaustive()
    }
}

impl DeviceKeys {
    /// Fresh keys from the OS CSPRNG. There is no constructor from caller-chosen
    /// entropy other than [`DeviceKeys::from_seed`], which exists only to reload
    /// a seed this function produced.
    pub fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        rng::fill(seed.as_mut())?;
        Self::from_seed(&seed)
    }

    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Result<Self> {
        let mut s = Zeroizing::new([0u8; 32]);
        s.copy_from_slice(&seed[..32]);
        let sign = SigningKey::from_bytes(&s);
        s.copy_from_slice(&seed[32..]);
        let dh = StaticSecret::from(*s);
        Ok(Self { sign, dh })
    }

    /// The 64-byte seed, for storing on this device. Nothing else ever needs it.
    pub fn seed(&self) -> Zeroizing<[u8; SEED_LEN]> {
        let mut out = Zeroizing::new([0u8; SEED_LEN]);
        out[..32].copy_from_slice(&self.sign.to_bytes());
        out[32..].copy_from_slice(&self.dh.to_bytes());
        out
    }

    pub fn sign_public(&self) -> [u8; 32] {
        self.sign.verifying_key().to_bytes()
    }

    pub fn dh_public(&self) -> [u8; 32] {
        PublicKey::from(&self.dh).to_bytes()
    }

    pub fn fingerprint(&self) -> [u8; FINGERPRINT_LEN] {
        fingerprint(&self.sign_public(), &self.dh_public())
    }

    /// Sign `msg` under a domain separator. Every signed message type in the
    /// relay protocol has its own domain, so a signature is good for one kind of
    /// statement only.
    pub fn sign(&self, domain: &[u8], msg: &[u8]) -> [u8; 64] {
        let mut m = Vec::with_capacity(domain.len() + msg.len());
        m.extend_from_slice(domain);
        m.extend_from_slice(msg);
        self.sign.sign(&m).to_bytes()
    }

    /// X25519 with a contributory check.
    pub fn dh(&self, peer: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
        dh(&self.dh, peer)
    }
}

/// X25519, refusing a low-order peer key.
///
/// A peer point of small order makes the shared secret all zeroes whatever our
/// private key is — the "result" would be known to anyone. That is the one
/// input X25519 does not reject on its own, and a hostile relay could supply it.
pub(crate) fn dh(secret: &StaticSecret, peer: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let shared = secret.diffie_hellman(&PublicKey::from(*peer));
    if !shared.was_contributory() {
        return Err(VaultError::InvalidInput("peer key is not a valid public key"));
    }
    Ok(Zeroizing::new(shared.to_bytes()))
}

pub fn verify(sign_pub: &[u8; 32], domain: &[u8], msg: &[u8], sig: &[u8; 64]) -> Result<()> {
    let key = VerifyingKey::from_bytes(sign_pub).map_err(|_| VaultError::AuthenticationFailed)?;
    let mut m = Vec::with_capacity(domain.len() + msg.len());
    m.extend_from_slice(domain);
    m.extend_from_slice(msg);
    key.verify_strict(&m, &Signature::from_bytes(sig)).map_err(|_| VaultError::AuthenticationFailed)
}

/// A device's fingerprint: BLAKE3 over both of its public keys.
pub fn fingerprint(sign_pub: &[u8; 32], dh_pub: &[u8; 32]) -> [u8; FINGERPRINT_LEN] {
    let mut h = blake3::Hasher::new();
    h.update(FINGERPRINT_DOMAIN);
    h.update(sign_pub);
    h.update(dh_pub);
    *h.finalize().as_bytes()
}

/// The six-digit short authentication string both screens display.
///
/// ```text
/// sas = base10( BLAKE3( "sns_vault/v1/sas" || sort(fp_a, fp_b) || context || nonce )[0..4]
///               mod 1_000_000 )
/// ```
///
/// `context` binds what the ceremony is *for* — a vault identity for a device
/// enrolment, or the vault identity for a guardian pairing — so a SAS computed
/// for one vault cannot be replayed into a ceremony for another.
///
/// Sorting makes the result independent of which side computes it. 10⁻⁶ per
/// attempt for an active substitution; the ceremony is not retryable without a
/// fresh nonce and visible user action.
pub fn sas(fp_a: &[u8; 32], fp_b: &[u8; 32], context: &[u8], nonce: &[u8; SESSION_NONCE_LEN]) -> String {
    let (lo, hi) = if fp_a <= fp_b { (fp_a, fp_b) } else { (fp_b, fp_a) };
    let mut h = blake3::Hasher::new();
    h.update(SAS_DOMAIN);
    h.update(lo);
    h.update(hi);
    h.update(&(context.len() as u32).to_be_bytes());
    h.update(context);
    h.update(nonce);
    let d = h.finalize();
    let n = u32::from_be_bytes([d.as_bytes()[0], d.as_bytes()[1], d.as_bytes()[2], d.as_bytes()[3]]) % 1_000_000;
    format!("{n:06}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_survive_a_round_trip_through_their_seed() {
        let a = DeviceKeys::generate().unwrap();
        let b = DeviceKeys::from_seed(&a.seed()).unwrap();
        assert_eq!(a.sign_public(), b.sign_public());
        assert_eq!(a.dh_public(), b.dh_public());
        assert_eq!(a.fingerprint(), b.fingerprint());
    }

    #[test]
    fn two_devices_are_two_identities() {
        let a = DeviceKeys::generate().unwrap();
        let b = DeviceKeys::generate().unwrap();
        assert_ne!(a.fingerprint(), b.fingerprint());
    }

    #[test]
    fn a_signature_is_bound_to_its_domain() {
        let a = DeviceKeys::generate().unwrap();
        let sig = a.sign(b"SNSV-A", b"hello");
        assert!(verify(&a.sign_public(), b"SNSV-A", b"hello", &sig).is_ok());
        assert!(verify(&a.sign_public(), b"SNSV-B", b"hello", &sig).is_err(), "domain not bound");
        assert!(verify(&a.sign_public(), b"SNSV-A", b"hellp", &sig).is_err(), "message not bound");
        let other = DeviceKeys::generate().unwrap();
        assert!(verify(&other.sign_public(), b"SNSV-A", b"hello", &sig).is_err(), "signer not bound");
    }

    #[test]
    fn both_sides_compute_the_same_sas() {
        let a = DeviceKeys::generate().unwrap();
        let b = DeviceKeys::generate().unwrap();
        let nonce = [7u8; SESSION_NONCE_LEN];
        let on_a = sas(&a.fingerprint(), &b.fingerprint(), b"vault", &nonce);
        let on_b = sas(&b.fingerprint(), &a.fingerprint(), b"vault", &nonce);
        assert_eq!(on_a, on_b);
        assert_eq!(on_a.len(), 6);
        assert!(on_a.chars().all(|c| c.is_ascii_digit()));
    }

    /// The attack the ceremony exists to catch: the server swaps in its own key.
    /// The two screens must then disagree.
    #[test]
    fn a_substituted_key_changes_the_sas() {
        let a = DeviceKeys::generate().unwrap();
        let b = DeviceKeys::generate().unwrap();
        let mitm = DeviceKeys::generate().unwrap();
        let nonce = [7u8; SESSION_NONCE_LEN];
        // A thinks it is talking to B but was handed the attacker's key.
        let on_a = sas(&a.fingerprint(), &mitm.fingerprint(), b"vault", &nonce);
        let on_b = sas(&b.fingerprint(), &a.fingerprint(), b"vault", &nonce);
        assert_ne!(on_a, on_b);
    }

    /// Substituting only the X25519 key — the one items get wrapped to — must be
    /// caught too. This is why the SAS runs over fingerprints, not signing keys.
    #[test]
    fn swapping_only_the_exchange_key_changes_the_fingerprint() {
        let a = DeviceKeys::generate().unwrap();
        let mitm = DeviceKeys::generate().unwrap();
        assert_ne!(fingerprint(&a.sign_public(), &a.dh_public()), fingerprint(&a.sign_public(), &mitm.dh_public()));
    }

    #[test]
    fn the_sas_is_bound_to_its_context_and_nonce() {
        let a = DeviceKeys::generate().unwrap();
        let b = DeviceKeys::generate().unwrap();
        let base = sas(&a.fingerprint(), &b.fingerprint(), b"vault-1", &[1; 16]);
        assert_ne!(base, sas(&a.fingerprint(), &b.fingerprint(), b"vault-2", &[1; 16]));
        assert_ne!(base, sas(&a.fingerprint(), &b.fingerprint(), b"vault-1", &[2; 16]));
    }

    #[test]
    fn a_low_order_peer_key_is_refused() {
        let a = DeviceKeys::generate().unwrap();
        // The all-zero point has order 1: every private key maps it to zero.
        assert!(a.dh(&[0u8; 32]).is_err());
        let b = DeviceKeys::generate().unwrap();
        assert_eq!(*a.dh(&b.dh_public()).unwrap(), *b.dh(&a.dh_public()).unwrap());
    }

    #[test]
    fn device_keys_do_not_print_their_secrets() {
        let a = DeviceKeys::generate().unwrap();
        let shown = format!("{a:?}");
        let seed = a.seed();
        let hex: String = seed[..8].iter().map(|b| format!("{b:02x}")).collect();
        assert!(!shown.contains(&hex));
    }
}
