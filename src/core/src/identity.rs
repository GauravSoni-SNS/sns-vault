#![forbid(unsafe_code)]
//! Account identity keys (Part III §1b).
//!
//! The server needs to know *who* is talking to it. A passkey is the strongest
//! answer and stays the default, but it requires a platform authenticator and a
//! credential stored on the device — neither of which exists when the browser
//! refuses storage, and neither of which travels to a new machine.
//!
//! This is the second answer: a signing key derived from the master passphrase
//! and a per-account salt the server hands out. Nothing is stored anywhere, so
//! the account is reachable from any browser with the passphrase alone.
//!
//! ```text
//! passphrase --NFKC--> Argon2id(auth_salt, params) --> MK_auth
//!            --HKDF(context = "sns_vault/v1/account-identity")--> seed(32)
//!            --> Ed25519 signing key      (public half goes to the server)
//! ```
//!
//! Three properties this construction has to have, and how each is obtained:
//!
//! 1. **It must never yield the vault key.** The auth salt is issued by the
//!    server and is a different value from the vault header's salt, and the HKDF
//!    context differs from every label in [`crate::kdf::labels`]. Two independent
//!    barriers, either of which alone would be sufficient.
//! 2. **A stolen database must not allow impersonation.** The server holds a
//!    *public* key. Verifying is all it can do.
//! 3. **A signature must not be replayable into a different ceremony.** The
//!    signed message binds a purpose byte and the account label alongside the
//!    challenge, so a registration signature is not a login signature.
//!
//! **The weakness, stated plainly:** an attacker holding the salt can guess
//! passphrases offline and check each guess against the stored public key. That
//! is the same exposure as a stolen vault header, and it is why the passphrase
//! policy and the Argon2id parameters are the ones they are. A passkey has no
//! equivalent weakness; where one is available it is the better credential.

use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::{Result, VaultError};
use crate::kdf::{master_key, normalize_passphrase, KdfParams, SALT_LEN};

/// HKDF context. Deliberately unlike anything in [`crate::kdf::labels`].
const CONTEXT: &[u8] = b"sns_vault/v1/account-identity";

/// Prefix on every signed message, so a signature produced here can never be
/// mistaken for a signature over anything else this key might one day sign.
const SIGN_DOMAIN: &[u8] = b"sns_vault/v1/account-auth\x00";

pub const PUBLIC_KEY_LEN: usize = 32;
pub const SIGNATURE_LEN: usize = 64;
/// Longest account label. Length-prefixed in the signed message, so the bound is
/// about sanity rather than about parsing.
pub const MAX_LABEL_LEN: usize = 64;

/// What the signature is for. Bound into the signed bytes as one byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Register = 1,
    Login = 2,
}

impl Purpose {
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "register" => Ok(Self::Register),
            "login" => Ok(Self::Login),
            _ => Err(VaultError::InvalidInput("unknown signature purpose")),
        }
    }
}

pub struct AccountIdentity {
    signing: SigningKey,
}

/// Redacted by hand. A derived `Debug` would print the signing key the first
/// time anything logged an error holding one.
impl core::fmt::Debug for AccountIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AccountIdentity").field("signing", &"<redacted>").finish()
    }
}

impl AccountIdentity {
    /// Derive the identity key. `passphrase` is raw UTF-8 bytes and is subject to
    /// the same normalization and minimum-length policy as the vault passphrase —
    /// there is no weaker path to an account than to its contents.
    pub fn derive(passphrase: &[u8], salt: &[u8; SALT_LEN], p: &KdfParams) -> Result<Self> {
        let normalized = normalize_passphrase(passphrase)?;
        let mk = master_key(&normalized, salt, p)?;

        let hk = Hkdf::<Sha256>::new(Some(CONTEXT), mk.expose());
        let mut seed = Zeroizing::new([0u8; 32]);
        hk.expand(b"ed25519", seed.as_mut()).map_err(|_| VaultError::InvalidInput("hkdf length"))?;

        Ok(Self { signing: SigningKey::from_bytes(&seed) })
    }

    pub fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.signing.verifying_key().to_bytes()
    }

    /// Sign a server challenge.
    ///
    /// ```text
    /// message = "sns_vault/v1/account-auth" || 0x00
    ///        || u8(purpose) || u8(label_len) || label || challenge
    /// ```
    ///
    /// The server rebuilds this byte for byte before verifying. Both the purpose
    /// and the label are inside it, so a signature is good for exactly one
    /// ceremony on exactly one account.
    pub fn sign(&self, purpose: Purpose, label: &str, challenge: &[u8]) -> Result<[u8; SIGNATURE_LEN]> {
        let msg = signing_message(purpose, label, challenge)?;
        Ok(self.signing.sign(&msg).to_bytes())
    }
}

fn signing_message(purpose: Purpose, label: &str, challenge: &[u8]) -> Result<Vec<u8>> {
    if label.is_empty() || label.len() > MAX_LABEL_LEN {
        return Err(VaultError::InvalidInput("account label length"));
    }
    if challenge.len() < 16 {
        return Err(VaultError::InvalidInput("challenge too short"));
    }
    let mut msg = Vec::with_capacity(SIGN_DOMAIN.len() + 2 + label.len() + challenge.len());
    msg.extend_from_slice(SIGN_DOMAIN);
    msg.push(purpose as u8);
    msg.push(label.len() as u8);
    msg.extend_from_slice(label.as_bytes());
    msg.extend_from_slice(challenge);
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdf::{labels, subkey};
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    // The vault floor, used everywhere below: these tests run Argon2id for real
    // and there are several of them.
    const P: KdfParams = KdfParams::FLOOR;
    const PASS: &[u8] = b"correct-horse-battery-staple";

    fn verify(pk: &[u8; 32], purpose: Purpose, label: &str, challenge: &[u8], sig: &[u8; 64]) -> bool {
        let key = match VerifyingKey::from_bytes(pk) {
            Ok(k) => k,
            Err(_) => return false,
        };
        let msg = match signing_message(purpose, label, challenge) {
            Ok(m) => m,
            Err(_) => return false,
        };
        key.verify(&msg, &Signature::from_bytes(sig)).is_ok()
    }

    #[test]
    fn signature_verifies_and_is_deterministic_in_the_key() {
        let salt = [3u8; SALT_LEN];
        let a = AccountIdentity::derive(PASS, &salt, &P).unwrap();
        let b = AccountIdentity::derive(PASS, &salt, &P).unwrap();
        assert_eq!(a.public_key(), b.public_key(), "same passphrase and salt must reach the same account");

        let challenge = [9u8; 32];
        let sig = a.sign(Purpose::Login, "alice", &challenge).unwrap();
        assert!(verify(&a.public_key(), Purpose::Login, "alice", &challenge, &sig));
    }

    #[test]
    fn a_signature_is_good_for_one_ceremony_only() {
        let salt = [3u8; SALT_LEN];
        let id = AccountIdentity::derive(PASS, &salt, &P).unwrap();
        let pk = id.public_key();
        let challenge = [9u8; 32];
        let sig = id.sign(Purpose::Register, "alice", &challenge).unwrap();

        // Right key, right challenge, wrong purpose.
        assert!(!verify(&pk, Purpose::Login, "alice", &challenge, &sig), "purpose is not bound");
        // Right key, right purpose, wrong account label.
        assert!(!verify(&pk, Purpose::Register, "alicf", &challenge, &sig), "label is not bound");
        // Right everything, different challenge.
        assert!(!verify(&pk, Purpose::Register, "alice", &[8u8; 32], &sig), "challenge is not bound");
    }

    #[test]
    fn a_different_passphrase_or_salt_is_a_different_account() {
        let id = AccountIdentity::derive(PASS, &[3u8; SALT_LEN], &P).unwrap();
        let other_pass = AccountIdentity::derive(b"correct-horse-battery-stapld", &[3u8; SALT_LEN], &P).unwrap();
        let other_salt = AccountIdentity::derive(PASS, &[4u8; SALT_LEN], &P).unwrap();
        assert_ne!(id.public_key(), other_pass.public_key());
        assert_ne!(id.public_key(), other_salt.public_key(), "the server's salt is not bound");
    }

    /// The property the whole design rests on: the account key is not the vault
    /// key, and knowing one says nothing about the other. Checked against the
    /// worst case — the same passphrase *and* the same salt on both sides.
    #[test]
    fn the_account_key_is_not_the_vault_key() {
        let salt = [3u8; SALT_LEN];
        let mk = master_key(&normalize_passphrase(PASS).unwrap(), &salt, &P).unwrap();
        let id = AccountIdentity::derive(PASS, &salt, &P).unwrap();
        let pk = id.public_key();

        assert_ne!(&pk[..], mk.expose(), "the account key is the master key");
        let vault_id = [0u8; 16];
        for label in [labels::KEK, labels::RECORD, labels::FILE_KEK, labels::INDEX, labels::META, labels::MANIFEST] {
            let k = subkey(&mk, &vault_id, label, 1).unwrap();
            assert_ne!(&pk[..], k.expose(), "the account key collides with {label}");
        }
    }

    #[test]
    fn the_passphrase_policy_applies_to_accounts_too() {
        assert_eq!(
            AccountIdentity::derive(b"short", &[3u8; SALT_LEN], &P).unwrap_err(),
            VaultError::WeakPassphrase,
        );
    }

    /// The message layout is implemented twice — here and in the server's
    /// `accountkey.js` — so it is pinned by a literal on both sides. If one
    /// implementation drifts, one of the two tests fails rather than sign-in
    /// quietly breaking for everyone.
    #[test]
    fn signing_message_matches_the_server_vector() {
        let msg = signing_message(Purpose::Login, "alice", &[9u8; 32]).unwrap();
        assert_eq!(
            msg,
            hex_literal::hex!(
                "736e735f7661756c742f76312f6163636f756e742d61757468000205616c696365"
                "0909090909090909090909090909090909090909090909090909090909090909"
            )
            .to_vec(),
        );
    }

    #[test]
    fn malformed_ceremony_inputs_are_refused() {
        let id = AccountIdentity::derive(PASS, &[3u8; SALT_LEN], &P).unwrap();
        assert!(id.sign(Purpose::Login, "", &[9u8; 32]).is_err(), "empty label accepted");
        assert!(id.sign(Purpose::Login, &"x".repeat(MAX_LABEL_LEN + 1), &[9u8; 32]).is_err(), "long label accepted");
        assert!(id.sign(Purpose::Login, "alice", &[9u8; 8]).is_err(), "short challenge accepted");
        assert!(Purpose::parse("logout").is_err());
    }
}
