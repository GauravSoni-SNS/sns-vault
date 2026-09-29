#![forbid(unsafe_code)]
//! Guarded items (Part IX §3, §4).
//!
//! A guarded item's secret fields cannot be decrypted from the unlocked vault
//! alone. Every decryption needs a value `Z` that only a guardian device can
//! compute, and a guardian computes it only after a person has seen which item
//! is being asked for, by which device, and approved it.
//!
//! ```text
//! IK            = 32 bytes CSPRNG                               item key
//! (e, E)        = fresh X25519 pair, per wrap; e destroyed after wrapping
//! Z_i           = X25519(e, guardian_i)
//! WK_i          = HKDF(ikm = GK || Z_i, salt = item_id,
//!                      info = "sns_vault/v1/guarded" || u16(gen) || guardian_id)
//! wrap_i        = AEAD(WK_i, IK, AAD 0x0B(item, revision, gen, guardian_id))
//! payload       = AEAD(HKDF(IK, "sns_vault/v1/guarded-record"), secret, AAD 0x01(...))
//! ```
//!
//! ## One deliberate deviation: GK instead of the VEK
//!
//! The specification mixes the **VEK** into `WK`. Here it is **GK**, a random
//! guard key created once per vault and held wrapped under the VEK in the vault
//! header. The property is the same — `WK` needs a vault-side secret *and* `Z`,
//! and neither alone suffices — but GK survives a VEK rotation by being
//! re-wrapped, where a VEK-derived `WK` would make every guarded item
//! undecryptable the moment the vault key rotated, with no way to re-wrap them
//! short of one guardian approval per item.
//!
//! What that costs, stated plainly: someone who steals a VEK also has GK, and a
//! later rotation does not take GK back. They still need `Z` for every item,
//! which is the entire point of the tier — but after a VEK exposure, the
//! guardians are the *only* remaining barrier for guarded items, not one of two.
//!
//! ## The recovery key is the guardian of last resort
//!
//! Every guarded item also carries a wrap to an X25519 key derived from the
//! recovery key. The client never holds that key's private half — it exists only
//! while someone has typed their 24 words in — so it adds no path for malware on
//! an unlocked machine. It is what lets a person who has lost every guardian get
//! their items back (AT-61), at the price of having the recovery key in hand.

use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::aead::{self, NONCE_LEN};
use crate::cbor::{Reader, Writer};
use crate::device::{self, DeviceKeys};
use crate::error::{Result, VaultError};
use crate::kdf::Key;
use crate::{aad, rng};

pub const GUARDIAN_ID_LEN: usize = 16;
/// The recovery key's slot. No real fingerprint prefix can be all 0xff with any
/// meaningful probability, and it is checked for explicitly anyway.
pub const RECOVERY_ID: [u8; GUARDIAN_ID_LEN] = [0xff; GUARDIAN_ID_LEN];

const BLOB_VERSION: u64 = 1;
const BLOB_FIELDS: usize = 10;
const WRAPPED_IK_LEN: usize = 32 + aead::TAG_LEN;
const MAX_WRAPS: usize = 16;
const MAX_SECRET_CT: usize = 128 * 1024;

pub const POLICY_ANY: u8 = 1;
pub const POLICY_DUAL: u8 = 2;

/// A guardian as a vault device knows it: an id and the key items are wrapped to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Guardian {
    pub id: [u8; GUARDIAN_ID_LEN],
    pub dh_pub: [u8; 32],
}

impl Guardian {
    /// The id is the first 16 bytes of the guardian's fingerprint, so it names
    /// both of its keys and cannot collide with a substituted one.
    pub fn new(sign_pub: &[u8; 32], dh_pub: &[u8; 32]) -> Self {
        let fp = device::fingerprint(sign_pub, dh_pub);
        let mut id = [0u8; GUARDIAN_ID_LEN];
        id.copy_from_slice(&fp[..GUARDIAN_ID_LEN]);
        Self { id, dh_pub: *dh_pub }
    }
}

/// The fields a guarded item protects. Everything else — title, username, URL —
/// stays in the ordinary record, so the item can still be listed, searched and
/// *named on the guardian's screen*, which is where the security actually lives.
pub struct Secret {
    pub password: Zeroizing<String>,
    pub notes: Zeroizing<String>,
}

impl core::fmt::Debug for Secret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Secret([redacted])")
    }
}

pub enum Policy<'a> {
    /// Any one enrolled guardian can open it (Tier B).
    Any(&'a [Guardian]),
    /// Both of two named guardians must participate (Tier C).
    Dual(&'a Guardian, &'a Guardian),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wrap {
    pub id: [u8; GUARDIAN_ID_LEN],
    pub nonce: [u8; NONCE_LEN],
    pub wrapped: [u8; WRAPPED_IK_LEN],
}

/// A parsed guarded blob. Public by construction — it is ciphertext and ids.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blob {
    pub e_pub: [u8; 32],
    pub generation: u16,
    pub revision: u64,
    pub policy: u8,
    /// For a dual-control item, the two guardians who must both participate.
    pub members: Vec<[u8; GUARDIAN_ID_LEN]>,
    pub wraps: Vec<Wrap>,
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
    /// Which recovery key this item is escrowed to, if any. Replacing the
    /// recovery key leaves older items escrowed to the old one until each is next
    /// opened and re-wrapped; this is how that is detected and counted.
    pub recovery_pub: Option<[u8; 32]>,
}

impl Blob {
    /// Which guardians can open this item on their own (Tier B), in order.
    pub fn guardian_ids(&self) -> Vec<[u8; GUARDIAN_ID_LEN]> {
        if self.policy == POLICY_DUAL {
            return self.members.clone();
        }
        self.wraps.iter().map(|w| w.id).filter(|id| *id != RECOVERY_ID).collect()
    }

    pub fn has_recovery_wrap(&self) -> bool {
        self.wraps.iter().any(|w| w.id == RECOVERY_ID)
    }
}

fn wrap_key(
    gk: &Key,
    zs: &[&[u8; 32]],
    item_id: &[u8; 16],
    generation: u16,
    id: &[u8; GUARDIAN_ID_LEN],
    dual: bool,
) -> Result<Zeroizing<[u8; 32]>> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(32 * (1 + zs.len())));
    ikm.extend_from_slice(gk.expose());
    for z in zs {
        ikm.extend_from_slice(*z);
    }
    let hk = Hkdf::<Sha256>::new(Some(item_id), &ikm);
    let mut info = Vec::with_capacity(40);
    info.extend_from_slice(if dual { b"sns_vault/v1/dual" as &[u8] } else { b"sns_vault/v1/guarded" });
    info.extend_from_slice(&generation.to_be_bytes());
    info.extend_from_slice(id);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(&info, out.as_mut()).map_err(|_| VaultError::InvalidInput("hkdf length"))?;
    Ok(out)
}

fn payload_key(ik: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let hk = Hkdf::<Sha256>::new(None, ik);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(b"sns_vault/v1/guarded-record", out.as_mut())
        .map_err(|_| VaultError::InvalidInput("hkdf length"))?;
    Ok(out)
}

/// The id a dual-control wrap is stored under: derived from both members, so it
/// cannot be confused with either one's single wrap.
pub fn dual_id(a: &[u8; GUARDIAN_ID_LEN], b: &[u8; GUARDIAN_ID_LEN]) -> [u8; GUARDIAN_ID_LEN] {
    let mut h = blake3::Hasher::new();
    h.update(b"sns_vault/v1/dual-id");
    h.update(a);
    h.update(b);
    let mut out = [0u8; GUARDIAN_ID_LEN];
    out.copy_from_slice(&h.finalize().as_bytes()[..GUARDIAN_ID_LEN]);
    out
}

fn seal_wrap(
    wk: &[u8; 32],
    ik: &[u8; 32],
    vault_id: &[u8; 16],
    item_id: &[u8; 16],
    revision: u64,
    generation: u16,
    id: [u8; GUARDIAN_ID_LEN],
) -> Result<Wrap> {
    let a = aad::guarded_item_key(vault_id, item_id, revision, generation, &id);
    let (nonce, ct) = aead::seal(wk, &a, ik)?;
    let wrapped: [u8; WRAPPED_IK_LEN] =
        ct.try_into().map_err(|_| VaultError::Malformed("wrapped item key length"))?;
    Ok(Wrap { id, nonce, wrapped })
}

/// Guard a secret. Returns the encoded blob to store inside the record.
///
/// The ephemeral private key lives for the length of this function. When it
/// returns, the only things that can recompute any `Z` are the guardians'
/// private keys and the recovery key — none of which this device holds.
#[allow(clippy::too_many_arguments)]
pub fn guard(
    gk: &Key,
    vault_id: &[u8; 16],
    item_id: &[u8; 16],
    revision: u64,
    generation: u16,
    secret: &Secret,
    policy: Policy<'_>,
    recovery_pub: Option<&[u8; 32]>,
) -> Result<Vec<u8>> {
    let mut ik = Zeroizing::new([0u8; 32]);
    rng::fill(ik.as_mut())?;
    let mut e_bytes = Zeroizing::new([0u8; 32]);
    rng::fill(e_bytes.as_mut())?;
    let e = StaticSecret::from(*e_bytes);
    e_bytes.zeroize();
    let e_pub = PublicKey::from(&e).to_bytes();

    let mut wraps = Vec::new();
    let mut members = Vec::new();
    let policy_byte = match policy {
        Policy::Any(guardians) => {
            if guardians.is_empty() {
                return Err(VaultError::InvalidInput("a guarded item needs at least one guardian"));
            }
            if guardians.len() > MAX_WRAPS - 1 {
                return Err(VaultError::InvalidInput("too many guardians"));
            }
            for g in guardians {
                if g.id == RECOVERY_ID {
                    return Err(VaultError::InvalidInput("guardian id collides with the recovery slot"));
                }
                let z = device::dh(&e, &g.dh_pub)?;
                let wk = wrap_key(gk, &[&z], item_id, generation, &g.id, false)?;
                wraps.push(seal_wrap(&wk, &ik, vault_id, item_id, revision, generation, g.id)?);
            }
            POLICY_ANY
        }
        Policy::Dual(a, b) => {
            if a.id == b.id {
                return Err(VaultError::InvalidInput("dual control needs two different guardians"));
            }
            let za = device::dh(&e, &a.dh_pub)?;
            let zb = device::dh(&e, &b.dh_pub)?;
            let id = dual_id(&a.id, &b.id);
            let wk = wrap_key(gk, &[&za, &zb], item_id, generation, &id, true)?;
            wraps.push(seal_wrap(&wk, &ik, vault_id, item_id, revision, generation, id)?);
            members.push(a.id);
            members.push(b.id);
            POLICY_DUAL
        }
    };

    if let Some(r) = recovery_pub {
        let z = device::dh(&e, r)?;
        let wk = wrap_key(gk, &[&z], item_id, generation, &RECOVERY_ID, false)?;
        wraps.push(seal_wrap(&wk, &ik, vault_id, item_id, revision, generation, RECOVERY_ID)?);
    }
    drop(e);

    // The protected fields, under a key only IK can produce.
    let mut pw = Writer::with_capacity(secret.password.len() + secret.notes.len() + 32);
    pw.map(2).key(0).text(&secret.password).key(1).text(&secret.notes);
    let plain = pw.into_bytes();
    let pk = payload_key(&ik)?;
    let (nonce, ciphertext) = aead::seal(&pk, &aad::record(vault_id, item_id, revision, generation), &plain)?;

    let mut w = Writer::with_capacity(ciphertext.len() + 96 * wraps.len() + 128);
    w.map(BLOB_FIELDS)
        .key(0).uint(BLOB_VERSION)
        .key(1).bytes(&e_pub)
        .key(2).uint(u64::from(generation))
        .key(3).uint(revision)
        .key(4).uint(u64::from(policy_byte))
        .key(5).array(wraps.len());
    for wr in &wraps {
        w.map(3).key(0).bytes(&wr.id).key(1).bytes(&wr.nonce).key(2).bytes(&wr.wrapped);
    }
    w.key(6).bytes(&nonce).key(7).bytes(&ciphertext).key(8).array(members.len());
    for m in &members {
        w.bytes(m);
    }
    w.key(9).bytes(recovery_pub.map_or(&[][..], |k| &k[..]));
    Ok(w.into_bytes().to_vec())
}

pub fn parse(bytes: &[u8]) -> Result<Blob> {
    let mut r = Reader::new(bytes);
    r.fixed_map(BLOB_FIELDS)?;
    r.key(0)?;
    if r.uint()? != BLOB_VERSION {
        return Err(VaultError::UnsupportedVersion);
    }
    r.key(1)?;
    let e_pub = r.bytes_exact::<32>()?;
    r.key(2)?;
    let generation = u16::try_from(r.uint()?).map_err(|_| VaultError::Malformed("generation"))?;
    r.key(3)?;
    let revision = r.uint()?;
    r.key(4)?;
    let policy = u8::try_from(r.uint()?).map_err(|_| VaultError::Malformed("policy"))?;
    if policy != POLICY_ANY && policy != POLICY_DUAL {
        return Err(VaultError::Malformed("policy"));
    }
    r.key(5)?;
    let n = r.array(MAX_WRAPS)?;
    let mut wraps = Vec::with_capacity(n);
    for _ in 0..n {
        r.fixed_map(3)?;
        r.key(0)?;
        let id = r.bytes_exact::<GUARDIAN_ID_LEN>()?;
        r.key(1)?;
        let nonce = r.bytes_exact::<NONCE_LEN>()?;
        r.key(2)?;
        let wrapped = r.bytes_exact::<WRAPPED_IK_LEN>()?;
        wraps.push(Wrap { id, nonce, wrapped });
    }
    r.key(6)?;
    let nonce = r.bytes_exact::<NONCE_LEN>()?;
    r.key(7)?;
    let ciphertext = r.bytes(MAX_SECRET_CT)?.to_vec();
    r.key(8)?;
    let m = r.array(2)?;
    let mut members = Vec::with_capacity(m);
    for _ in 0..m {
        members.push(r.bytes_exact::<GUARDIAN_ID_LEN>()?);
    }
    r.key(9)?;
    let rp = r.bytes(32)?;
    let recovery_pub = match rp.len() {
        0 => None,
        32 => {
            let mut k = [0u8; 32];
            k.copy_from_slice(rp);
            Some(k)
        }
        _ => return Err(VaultError::Malformed("recovery key length")),
    };
    r.finish()?;
    if policy == POLICY_DUAL && members.len() != 2 {
        return Err(VaultError::Malformed("dual-control item without two members"));
    }
    if recovery_pub.is_some() != wraps.iter().any(|w| w.id == RECOVERY_ID) {
        return Err(VaultError::Malformed("recovery wrap without its key, or the reverse"));
    }
    Ok(Blob { e_pub, generation, revision, policy, members, wraps, nonce, ciphertext, recovery_pub })
}

fn decrypt_payload(ik: &[u8; 32], vault_id: &[u8; 16], item_id: &[u8; 16], blob: &Blob) -> Result<Secret> {
    let pk = payload_key(ik)?;
    let plain = aead::open(&pk, &blob.nonce, &aad::record(vault_id, item_id, blob.revision, blob.generation), &blob.ciphertext)?;
    let mut r = Reader::new(&plain);
    r.fixed_map(2)?;
    r.key(0)?;
    let password = Zeroizing::new(r.text(crate::record::limits::PASSWORD)?.to_owned());
    r.key(1)?;
    let notes = Zeroizing::new(r.text(crate::record::limits::NOTES)?.to_owned());
    r.finish()?;
    Ok(Secret { password, notes })
}

fn unwrap_ik(wk: &[u8; 32], wrap: &Wrap, vault_id: &[u8; 16], item_id: &[u8; 16], blob: &Blob) -> Result<Zeroizing<[u8; 32]>> {
    let a = aad::guarded_item_key(vault_id, item_id, blob.revision, blob.generation, &wrap.id);
    let plain = aead::open(wk, &wrap.nonce, &a, &wrap.wrapped)?;
    let mut ik = Zeroizing::new([0u8; 32]);
    if plain.len() != 32 {
        return Err(VaultError::Malformed("item key length"));
    }
    ik.copy_from_slice(&plain);
    Ok(ik)
}

/// Open with one guardian's `Z` (Tier B), or with the recovery key's `Z` using
/// [`RECOVERY_ID`].
pub fn open_single(
    gk: &Key,
    vault_id: &[u8; 16],
    item_id: &[u8; 16],
    blob: &Blob,
    id: &[u8; GUARDIAN_ID_LEN],
    z: &[u8; 32],
) -> Result<Secret> {
    if blob.policy == POLICY_DUAL && *id != RECOVERY_ID {
        // A dual-control item cannot be opened by one of its guardians alone.
        return Err(VaultError::InvalidInput("this item needs both of its guardians"));
    }
    let wrap = blob.wraps.iter().find(|w| &w.id == id).ok_or(VaultError::NotFound)?;
    let wk = wrap_key(gk, &[z], item_id, blob.generation, id, false)?;
    let ik = unwrap_ik(&wk, wrap, vault_id, item_id, blob)?;
    decrypt_payload(&ik, vault_id, item_id, blob)
}

/// Open a dual-control item with both members' `Z` values, in member order.
pub fn open_dual(
    gk: &Key,
    vault_id: &[u8; 16],
    item_id: &[u8; 16],
    blob: &Blob,
    z_a: &[u8; 32],
    z_b: &[u8; 32],
) -> Result<Secret> {
    if blob.policy != POLICY_DUAL {
        return Err(VaultError::InvalidInput("not a dual-control item"));
    }
    let id = dual_id(&blob.members[0], &blob.members[1]);
    let wrap = blob.wraps.iter().find(|w| w.id == id).ok_or(VaultError::NotFound)?;
    let wk = wrap_key(gk, &[z_a, z_b], item_id, blob.generation, &id, true)?;
    let ik = unwrap_ik(&wk, wrap, vault_id, item_id, blob)?;
    decrypt_payload(&ik, vault_id, item_id, blob)
}

/// What a guardian computes once a person has approved: `Z = X25519(g, E)`.
pub fn guardian_z(guardian: &DeviceKeys, e_pub: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    guardian.dh(e_pub)
}

/// `Z` for the recovery slot, from the recovery key's guard secret.
pub fn recovery_z(recovery_guard: &StaticSecret, e_pub: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    device::dh(recovery_guard, e_pub)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::RecoveryKey;
    use crate::secret::SecretKey;

    const VAULT: [u8; 16] = [1; 16];
    const ITEM: [u8; 16] = [2; 16];

    fn gk() -> Key {
        SecretKey::from_slice(&[9u8; 32]).unwrap()
    }

    fn secret() -> Secret {
        Secret {
            password: Zeroizing::new("hunter2-but-longer".to_owned()),
            notes: Zeroizing::new("security question: first pet".to_owned()),
        }
    }

    fn guardian() -> (DeviceKeys, Guardian) {
        let d = DeviceKeys::generate().unwrap();
        let g = Guardian::new(&d.sign_public(), &d.dh_public());
        (d, g)
    }

    #[test]
    fn a_guardian_opens_what_was_wrapped_to_it() {
        let (dev, g) = guardian();
        let blob = guard(&gk(), &VAULT, &ITEM, 3, 1, &secret(), Policy::Any(&[g]), None).unwrap();
        let blob = parse(&blob).unwrap();

        let z = guardian_z(&dev, &blob.e_pub).unwrap();
        let s = open_single(&gk(), &VAULT, &ITEM, &blob, &g.id, &z).unwrap();
        assert_eq!(s.password.as_str(), "hunter2-but-longer");
        assert_eq!(s.notes.as_str(), "security question: first pet");
    }

    /// AT-55. The unlocked vault — GK, every stored byte — is not enough. Without
    /// a guardian's Z there is no key to try; guessing Z is guessing an X25519
    /// shared secret.
    #[test]
    fn the_unlocked_vault_alone_cannot_open_a_guarded_item() {
        let (_dev, g) = guardian();
        let blob = parse(&guard(&gk(), &VAULT, &ITEM, 1, 1, &secret(), Policy::Any(&[g]), None).unwrap()).unwrap();

        // Everything a compromised desktop has: GK and E. The best it can do is
        // substitute something it can compute for Z.
        for fake in [[0u8; 32], blob.e_pub, *gk().expose().first_chunk::<32>().unwrap()] {
            assert!(open_single(&gk(), &VAULT, &ITEM, &blob, &g.id, &fake).is_err());
        }
        // And the secret is not sitting in the blob in the clear.
        let raw = guard(&gk(), &VAULT, &ITEM, 1, 1, &secret(), Policy::Any(&[g]), None).unwrap();
        assert!(!raw.windows(7).any(|w| w == b"hunter2"));
    }

    /// AT-63's core property, for X25519 guardians: a different guardian cannot
    /// produce the Z that opens someone else's wrap.
    #[test]
    fn another_guardian_cannot_stand_in() {
        let (_a_dev, a) = guardian();
        let (b_dev, _b) = guardian();
        let blob = parse(&guard(&gk(), &VAULT, &ITEM, 1, 1, &secret(), Policy::Any(&[a]), None).unwrap()).unwrap();
        let wrong_z = guardian_z(&b_dev, &blob.e_pub).unwrap();
        assert!(open_single(&gk(), &VAULT, &ITEM, &blob, &a.id, &wrong_z).is_err());
    }

    /// A compromised or coerced guardian has Z but not GK.
    #[test]
    fn a_guardian_alone_cannot_open_it_either() {
        let (dev, g) = guardian();
        let blob = parse(&guard(&gk(), &VAULT, &ITEM, 1, 1, &secret(), Policy::Any(&[g]), None).unwrap()).unwrap();
        let z = guardian_z(&dev, &blob.e_pub).unwrap();
        let other_gk = SecretKey::from_slice(&[8u8; 32]).unwrap();
        assert!(open_single(&other_gk, &VAULT, &ITEM, &blob, &g.id, &z).is_err());
    }

    #[test]
    fn any_one_of_several_guardians_suffices() {
        let (a_dev, a) = guardian();
        let (b_dev, b) = guardian();
        let blob = parse(&guard(&gk(), &VAULT, &ITEM, 1, 1, &secret(), Policy::Any(&[a, b]), None).unwrap()).unwrap();
        assert_eq!(blob.guardian_ids(), vec![a.id, b.id]);
        for (dev, g) in [(&a_dev, a), (&b_dev, b)] {
            let z = guardian_z(dev, &blob.e_pub).unwrap();
            assert!(open_single(&gk(), &VAULT, &ITEM, &blob, &g.id, &z).is_ok());
        }
    }

    /// AT-64. Dual control: one approval is not enough.
    #[test]
    fn dual_control_needs_both() {
        let (a_dev, a) = guardian();
        let (b_dev, b) = guardian();
        let blob = parse(&guard(&gk(), &VAULT, &ITEM, 1, 1, &secret(), Policy::Dual(&a, &b), None).unwrap()).unwrap();
        let za = guardian_z(&a_dev, &blob.e_pub).unwrap();
        let zb = guardian_z(&b_dev, &blob.e_pub).unwrap();

        assert!(open_single(&gk(), &VAULT, &ITEM, &blob, &a.id, &za).is_err(), "one guardian opened a dual item");
        assert!(open_dual(&gk(), &VAULT, &ITEM, &blob, &za, &za).is_err(), "the same approval counted twice");
        let s = open_dual(&gk(), &VAULT, &ITEM, &blob, &za, &zb).unwrap();
        assert_eq!(s.password.as_str(), "hunter2-but-longer");
    }

    /// AT-61's mechanism: every guardian gone, the recovery key opens the item.
    #[test]
    fn the_recovery_key_is_a_guardian_of_last_resort() {
        let (_dev, g) = guardian();
        let rk = RecoveryKey::generate().unwrap();
        let (r_secret, r_pub) = rk.guard_keys().unwrap();

        let blob = parse(
            &guard(&gk(), &VAULT, &ITEM, 1, 1, &secret(), Policy::Any(&[g]), Some(&r_pub)).unwrap(),
        )
        .unwrap();
        assert!(blob.has_recovery_wrap());

        let z = recovery_z(&r_secret, &blob.e_pub).unwrap();
        let s = open_single(&gk(), &VAULT, &ITEM, &blob, &RECOVERY_ID, &z).unwrap();
        assert_eq!(s.password.as_str(), "hunter2-but-longer");

        // A different recovery key does not.
        let (other, _) = RecoveryKey::generate().unwrap().guard_keys().unwrap();
        let wrong = recovery_z(&other, &blob.e_pub).unwrap();
        assert!(open_single(&gk(), &VAULT, &ITEM, &blob, &RECOVERY_ID, &wrong).is_err());
    }

    /// AT-56. After a reveal the item is re-wrapped under a fresh ephemeral key;
    /// the Z that was released opens nothing that still exists.
    #[test]
    fn a_released_z_is_dead_after_the_ratchet() {
        let (dev, g) = guardian();
        let old = parse(&guard(&gk(), &VAULT, &ITEM, 1, 1, &secret(), Policy::Any(&[g]), None).unwrap()).unwrap();
        let released = guardian_z(&dev, &old.e_pub).unwrap();

        let new = parse(&guard(&gk(), &VAULT, &ITEM, 2, 1, &secret(), Policy::Any(&[g]), None).unwrap()).unwrap();
        assert_ne!(new.e_pub, old.e_pub);
        assert!(open_single(&gk(), &VAULT, &ITEM, &new, &g.id, &released).is_err());
    }

    #[test]
    fn a_wrap_is_bound_to_its_item_revision_and_vault() {
        let (dev, g) = guardian();
        let blob = parse(&guard(&gk(), &VAULT, &ITEM, 4, 1, &secret(), Policy::Any(&[g]), None).unwrap()).unwrap();
        let z = guardian_z(&dev, &blob.e_pub).unwrap();

        assert!(open_single(&gk(), &VAULT, &[3; 16], &blob, &g.id, &z).is_err(), "item id not bound");
        assert!(open_single(&gk(), &[7; 16], &ITEM, &blob, &g.id, &z).is_err(), "vault id not bound");
        let mut shifted = blob.clone();
        shifted.revision = 5;
        assert!(open_single(&gk(), &VAULT, &ITEM, &shifted, &g.id, &z).is_err(), "revision not bound");
    }

    #[test]
    fn nonsense_policies_are_refused() {
        let (_d, g) = guardian();
        assert!(guard(&gk(), &VAULT, &ITEM, 1, 1, &secret(), Policy::Any(&[]), None).is_err());
        assert!(guard(&gk(), &VAULT, &ITEM, 1, 1, &secret(), Policy::Dual(&g, &g), None).is_err());
    }

    #[test]
    fn a_blob_round_trips() {
        let (_d, g) = guardian();
        let raw = guard(&gk(), &VAULT, &ITEM, 1, 1, &secret(), Policy::Any(&[g]), None).unwrap();
        let b = parse(&raw).unwrap();
        assert_eq!(b.policy, POLICY_ANY);
        assert_eq!(b.wraps.len(), 1);
        let mut bad = raw.clone();
        bad.truncate(bad.len() - 3);
        assert!(parse(&bad).is_err());
    }
}
