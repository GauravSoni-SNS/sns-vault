#![forbid(unsafe_code)]
//! Shared vaults (docs/ORGANIZATIONS_PLAN.md, layer 2).
//!
//! ```text
//! sharing secret  = X25519 from HKDF(guard key, vault id, "sns_vault/v1/sharing")
//!                   — one per person: the same on every device that opens their
//!                     vault, and it survives a vault-key rotation
//! shared key      = 32 random bytes, per shared vault and key generation
//! granted copy    = sealbox(member's sharing public key, shared key,
//!                           context = "SNSV-SHARED-KEY/v1" || shared id || generation)
//! item            = sns-record/1 envelope under the shared key, AAD tag 0x10
//!                   binding (shared id, item id, revision, generation)
//! name            = nonce || XChaCha20-Poly1305(shared key, padded name,
//!                   AAD tag 0x11 binding (shared id, generation))
//! ```
//!
//! The server stores granted copies, items and names: all locked. An admin who
//! was never granted a copy cannot open a shared vault — granting is done by a
//! member who holds the key, never by the server.
//!
//! What this does not stop, stated plainly: the server hands out members'
//! public keys, so a malicious server could offer its own key at the moment
//! someone grants access. Comparing key fingerprints (`fingerprint`) defeats it.

use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::aad;
use crate::aead::{self, NONCE_LEN, TAG_LEN};
use crate::error::{Result, VaultError};
use crate::kdf::{self, labels, Key};
use crate::record::{self, Record};
use crate::secret::SecretKey;

const KEY_CONTEXT: &[u8] = b"SNSV-SHARED-KEY/v1";
/// Names are padded to a multiple of this, so their length says little.
const NAME_BLOCK: usize = 32;
pub const NAME_MAX: usize = 100;

/// This person's sharing secret, derived from their vault's guard key.
pub fn sharing_secret(guard_key: &Key, vault_id: &[u8; 16]) -> Result<StaticSecret> {
    let k = kdf::subkey(guard_key, vault_id, labels::SHARING, 1)?;
    let mut bytes = Zeroizing::new([0u8; 32]);
    bytes.copy_from_slice(k.expose());
    Ok(StaticSecret::from(*bytes))
}

pub fn sharing_public(secret: &StaticSecret) -> [u8; 32] {
    PublicKey::from(secret).to_bytes()
}

/// Sixteen hex digits of BLAKE3 over a sharing public key, grouped in fours —
/// what two people compare to be sure the server did not substitute a key.
pub fn fingerprint(public: &[u8; 32]) -> String {
    let h = blake3::hash(public);
    let hex: String = h.as_bytes()[..8].iter().map(|b| format!("{b:02x}")).collect();
    hex.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap_or("")).collect::<Vec<_>>().join(" ")
}

/// A fresh key for a new shared vault (or a new generation of one).
pub fn new_key() -> Result<Key> {
    SecretKey::random()
}

fn key_context(shared_id: &[u8; 16], generation: u16) -> Vec<u8> {
    let mut c = Vec::with_capacity(KEY_CONTEXT.len() + 18);
    c.extend_from_slice(KEY_CONTEXT);
    c.extend_from_slice(shared_id);
    c.extend_from_slice(&generation.to_be_bytes());
    c
}

/// Seal a shared vault's key for one member. Only their sharing secret opens it,
/// and only as this shared vault at this generation.
pub fn grant(recipient_public: &[u8; 32], shared_id: &[u8; 16], generation: u16, key: &Key) -> Result<Vec<u8>> {
    crate::sealbox::seal(recipient_public, &key_context(shared_id, generation), key.expose())
}

/// Open a granted copy of a shared vault's key.
pub fn open_grant(secret: &StaticSecret, shared_id: &[u8; 16], generation: u16, sealed: &[u8]) -> Result<Key> {
    let plain = crate::sealbox::open_with_secret(secret, &key_context(shared_id, generation), sealed)?;
    if plain.len() != 32 {
        return Err(VaultError::Malformed("shared key length"));
    }
    SecretKey::from_slice(&plain)
}

pub fn seal_item(key: &Key, shared_id: &[u8; 16], item_id: &[u8; 16], revision: u64, generation: u16, item: &Record) -> Result<Vec<u8>> {
    let aad = aad::shared_item(shared_id, item_id, revision, generation);
    record::seal_with_aad(key.expose(), &aad, item_id, revision, generation, item)
}

pub fn open_item(
    key: &Key,
    shared_id: &[u8; 16],
    expected_id: &[u8; 16],
    expected_revision: u64,
    expected_generation: u16,
    envelope: &[u8],
) -> Result<Record> {
    let aad = aad::shared_item(shared_id, expected_id, expected_revision, expected_generation);
    record::open_with_aad(key.expose(), &aad, expected_id, expected_revision, expected_generation, envelope)
}

pub fn seal_name(key: &Key, shared_id: &[u8; 16], generation: u16, name: &str) -> Result<Vec<u8>> {
    let name = name.trim();
    if name.is_empty() || name.len() > NAME_MAX {
        return Err(VaultError::InvalidInput("shared vault name"));
    }
    // u8 length, the name, zero padding to the block.
    let padded_len = (1 + name.len()).div_ceil(NAME_BLOCK) * NAME_BLOCK;
    let mut plain = Zeroizing::new(vec![0u8; padded_len]);
    plain[0] = name.len() as u8;
    plain[1..1 + name.len()].copy_from_slice(name.as_bytes());
    let (nonce, ct) = aead::seal(key.expose(), &aad::shared_name(shared_id, generation), &plain)?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn open_name(key: &Key, shared_id: &[u8; 16], generation: u16, sealed: &[u8]) -> Result<String> {
    if sealed.len() < NONCE_LEN + TAG_LEN + 1 || sealed.len() > NONCE_LEN + TAG_LEN + 256 {
        return Err(VaultError::Malformed("shared vault name"));
    }
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&sealed[..NONCE_LEN]);
    let plain = aead::open(key.expose(), &nonce, &aad::shared_name(shared_id, generation), &sealed[NONCE_LEN..])?;
    let len = usize::from(*plain.first().ok_or(VaultError::Malformed("shared vault name"))?);
    if len == 0 || 1 + len > plain.len() || plain[1 + len..].iter().any(|b| *b != 0) {
        return Err(VaultError::Malformed("shared vault name"));
    }
    String::from_utf8(plain[1..1 + len].to_vec()).map_err(|_| VaultError::Malformed("shared vault name"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: [u8; 16] = [0x51; 16];
    const OTHER: [u8; 16] = [0x52; 16];
    const ITEM: [u8; 16] = [0x61; 16];

    fn person() -> (StaticSecret, [u8; 32]) {
        let gk = SecretKey::random().unwrap();
        let secret = sharing_secret(&gk, &[rand_byte(); 16]).unwrap();
        let public = sharing_public(&secret);
        (secret, public)
    }

    fn rand_byte() -> u8 {
        let mut b = [0u8; 1];
        crate::rng::fill(&mut b).unwrap();
        b[0]
    }

    fn item(password: &str) -> Record {
        // Record wipes itself on drop, so it is filled in field by field.
        let mut r = Record::default();
        r.title = "Bank".into();
        r.username = "office".into();
        r.password = password.into();
        r
    }

    #[test]
    fn the_sharing_secret_is_the_same_wherever_the_vault_is_opened() {
        let gk = SecretKey::from_slice(&[7u8; 32]).unwrap();
        let a = sharing_public(&sharing_secret(&gk, &S).unwrap());
        let b = sharing_public(&sharing_secret(&gk, &S).unwrap());
        assert_eq!(a, b);
        // A different vault (or guard key) is a different person.
        assert_ne!(a, sharing_public(&sharing_secret(&gk, &OTHER).unwrap()));
    }

    #[test]
    fn a_granted_key_opens_only_for_its_member() {
        let (alice, alice_pub) = person();
        let (eve, _) = person();
        let key = new_key().unwrap();
        let sealed = grant(&alice_pub, &S, 1, &key).unwrap();
        assert_eq!(open_grant(&alice, &S, 1, &sealed).unwrap().expose(), key.expose());
        assert!(open_grant(&eve, &S, 1, &sealed).is_err(), "someone else opened a grant");
    }

    #[test]
    fn a_granted_key_is_bound_to_its_shared_vault_and_generation() {
        let (alice, alice_pub) = person();
        let key = new_key().unwrap();
        let sealed = grant(&alice_pub, &S, 1, &key).unwrap();
        assert!(open_grant(&alice, &OTHER, 1, &sealed).is_err(), "moved to another shared vault");
        assert!(open_grant(&alice, &S, 2, &sealed).is_err(), "presented as another generation");
    }

    #[test]
    fn a_low_order_public_key_is_refused() {
        // The all-zero point would make the shared secret predictable.
        let key = new_key().unwrap();
        assert!(grant(&[0u8; 32], &S, 1, &key).is_err());
    }

    #[test]
    fn items_round_trip_and_are_bound_to_their_place() {
        let key = new_key().unwrap();
        let env = seal_item(&key, &S, &ITEM, 3, 1, &item("s3cret")).unwrap();
        assert_eq!(open_item(&key, &S, &ITEM, 3, 1, &env).unwrap().password, "s3cret");
        assert!(open_item(&key, &OTHER, &ITEM, 3, 1, &env).is_err(), "moved to another shared vault");
        assert!(open_item(&key, &S, &[0x62; 16], 3, 1, &env).is_err(), "presented as another item");
        assert!(open_item(&key, &S, &ITEM, 2, 1, &env).is_err(), "rolled back to an older revision");
        assert!(open_item(&key, &S, &ITEM, 3, 2, &env).is_err(), "presented as another generation");
        let other_key = new_key().unwrap();
        assert!(open_item(&other_key, &S, &ITEM, 3, 1, &env).is_err(), "opened with another key");
    }

    #[test]
    fn a_shared_item_is_never_a_personal_record() {
        // Same key, same ids: the different tag alone must keep them apart.
        let key = new_key().unwrap();
        let shared = seal_item(&key, &S, &ITEM, 1, 1, &item("x")).unwrap();
        assert!(record::open(key.expose(), &S, &ITEM, 1, 1, &shared).is_err());
        let personal = record::seal(key.expose(), &S, &ITEM, 1, 1, &item("y")).unwrap();
        assert!(open_item(&key, &S, &ITEM, 1, 1, &personal).is_err());
    }

    #[test]
    fn names_round_trip_padded_and_bound() {
        let key = new_key().unwrap();
        let a = seal_name(&key, &S, 1, "Litigation team").unwrap();
        let b = seal_name(&key, &S, 1, "HR").unwrap();
        assert_eq!(a.len(), b.len(), "name length shows through the padding");
        assert_eq!(open_name(&key, &S, 1, &a).unwrap(), "Litigation team");
        assert!(open_name(&key, &OTHER, 1, &a).is_err());
        assert!(open_name(&key, &S, 2, &a).is_err());
        assert!(seal_name(&key, &S, 1, "").is_err());
        assert!(seal_name(&key, &S, 1, &"x".repeat(NAME_MAX + 1)).is_err());
    }

    #[test]
    fn fingerprints_are_short_stable_and_distinct() {
        let (_, a) = person();
        let (_, b) = person();
        assert_eq!(fingerprint(&a), fingerprint(&a));
        assert_ne!(fingerprint(&a), fingerprint(&b));
        assert_eq!(fingerprint(&a).len(), 19); // "xxxx xxxx xxxx xxxx"
    }
}
