#![forbid(unsafe_code)]
//! The signed vault manifest (Part IV §2, §3, §4).
//!
//! Encryption stops the server reading the vault. It does not stop the server
//! *lying about what the vault contains*. A server that cannot decrypt a record
//! can still omit it from a sync response and claim it never existed, or serve
//! one device a history it never shows another. AEAD has nothing to say about
//! either: both are statements about a set, and AEAD authenticates elements.
//!
//! The manifest is the client's own signed statement of what the vault holds.
//! The server stores and transports it and cannot forge it, because signing
//! needs a key derived from the VEK.
//!
//! Two properties do the work:
//!
//! * **A deletion is a positive assertion.** Tombstones are Merkle leaves, not
//!   absences. There is no way to remove an object without saying so, signed.
//! * **The chain is linked.** Every manifest names the hash of the one before
//!   it, and the counter only goes up. Replaying an old manifest is detected
//!   even though it is perfectly signed.
//!
//! ## What this module does not defend against, stated plainly
//!
//! In this web build the per-device signing keys are derived from the VEK rather
//! than generated on each device. Against the adversary this level is aimed at —
//! a malicious *server* — that is sufficient: the server has no VEK and can forge
//! nothing. It does mean one compromised device that already holds the VEK could
//! sign as another device. A device that holds the VEK can read the whole vault
//! anyway, so this loses nothing to that adversary; it does mean the roster is
//! not evidence of *which* device acted. Hardware-backed per-device keys are an
//! L7 item and are noted as such in the roadmap.

use blake3::Hasher;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use zeroize::Zeroizing;

use crate::cbor::{Reader, Writer};
use crate::error::{Result, VaultError};
use crate::kdf::{labels, subkey, KdfParams, Key};

pub const MANIFEST_FORMAT_VERSION: u16 = 1;

/// Domain separators. Distinct prefixes mean a manifest signature can never be
/// replayed as a head attestation, or as an account-key signature.
const MANIFEST_DOMAIN: &[u8] = b"SNSV-MANIFEST";
const HEAD_DOMAIN: &[u8] = b"SNSV-HEAD";
const LEAF_DOMAIN: &[u8] = b"SNSV-LEAF";
const NODE_DOMAIN: &[u8] = b"SNSV-NODE";

/// Sanity bounds. A malicious server must not be able to make the client
/// allocate without limit by claiming a large roster or leaf count.
const MAX_DEVICES: usize = 64;
const MAX_MANIFEST_BYTES: usize = 64 * 1024;
const MAX_LEAVES: u32 = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ObjectKind {
    Record = 1,
    File = 2,
}

impl ObjectKind {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::Record),
            2 => Ok(Self::File),
            _ => Err(VaultError::Malformed("object kind")),
        }
    }
}

/// One live object, as the manifest commits to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Leaf {
    pub kind: ObjectKind,
    pub id: [u8; 16],
    pub revision: u64,
    pub is_tombstone: bool,
    /// BLAKE3 of the stored ciphertext envelope.
    pub content_hash: [u8; 32],
}

impl Leaf {
    /// ```text
    /// leaf = BLAKE3("SNSV-LEAF" || u8(kind) || id || u64_be(revision)
    ///               || u8(is_tombstone) || content_hash)
    /// ```
    pub fn hash(&self) -> [u8; 32] {
        let mut h = Hasher::new();
        h.update(LEAF_DOMAIN);
        h.update(&[self.kind as u8]);
        h.update(&self.id);
        h.update(&self.revision.to_be_bytes());
        h.update(&[u8::from(self.is_tombstone)]);
        h.update(&self.content_hash);
        *h.finalize().as_bytes()
    }

    /// Sort key. Ordering is part of the commitment: two clients holding the same
    /// objects must compute the same root.
    fn order(&self) -> ([u8; 16], u8) {
        (self.id, self.kind as u8)
    }
}

/// Merkle root over the sorted leaf set.
///
/// An odd node is **promoted**, never duplicated. Duplicating the last node is
/// the classic second-preimage trap (CVE-2012-2459 in Bitcoin): two different
/// leaf sets hash to one root, which would let a server drop an object without
/// changing the root.
pub fn merkle_root(leaves: &[Leaf]) -> [u8; 32] {
    if leaves.is_empty() {
        // A vault with nothing in it still needs a stable, distinct commitment —
        // otherwise "empty" and "I am withholding everything" look the same.
        let mut h = Hasher::new();
        h.update(NODE_DOMAIN);
        h.update(b"empty");
        return *h.finalize().as_bytes();
    }

    let mut sorted: Vec<&Leaf> = leaves.iter().collect();
    sorted.sort_by_key(|l| l.order());

    let mut level: Vec<[u8; 32]> = sorted.iter().map(|l| l.hash()).collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut pairs = level.chunks_exact(2);
        for pair in &mut pairs {
            let mut h = Hasher::new();
            h.update(NODE_DOMAIN);
            h.update(&pair[0]);
            h.update(&pair[1]);
            next.push(*h.finalize().as_bytes());
        }
        // The odd one out is carried up unchanged.
        if let [last] = pairs.remainder() {
            next.push(*last);
        }
        level = next;
    }
    level[0]
}

pub const ROLE_DEVICE: u8 = 1;
pub const ROLE_GUARDIAN: u8 = 2;

const APPROVE_DOMAIN: &[u8] = b"SNSV-APPROVE";
/// The deepest approval chain followed. A roster with a longer one is refused
/// rather than walked: it is either absurd or constructed.
const MAX_CHAIN: usize = 16;

/// A device — or a guardian — as the roster records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceEntry {
    /// Ed25519 identity key.
    pub pubkey: [u8; 32],
    /// Coarse platform string. Not a device name — names are user data.
    pub platform: String,
    pub approved_at: u64,
    /// 0 means "not revoked". Encoded as an integer so the CBOR stays fixed-shape.
    pub revoked_at: u64,
    /// [`ROLE_DEVICE`] holds the vault; [`ROLE_GUARDIAN`] never does, and only
    /// participates in opening guarded items.
    pub role: u8,
    /// X25519 key. For a guardian, what guarded items are wrapped to.
    pub dh_pub: [u8; 32],
    /// Who approved this entry. Its own key for the vault's first device; all
    /// zeroes for a device that has joined but not yet been approved.
    pub approved_by: [u8; 32],
    /// The approver's signature over [`approval_message`]. This is what makes an
    /// approval an act of a specific device rather than a field anyone holding
    /// the vault key could set.
    pub approval_sig: Vec<u8>,
    /// Display name, encrypted under a VEK subkey. The server never sees names.
    pub name_enc: Vec<u8>,
}

impl DeviceEntry {
    pub fn is_active(&self) -> bool {
        self.revoked_at == 0
    }

    pub fn is_pending(&self) -> bool {
        self.approved_by == [0u8; 32]
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        crate::device::fingerprint(&self.pubkey, &self.dh_pub)
    }
}

/// What an approver signs.
///
/// Binds the vault, the approved device's fingerprint — both of its keys — its
/// role, and when. An approval cannot be moved to another vault, another key, or
/// promoted from device to guardian.
pub fn approval_message(vault_id: &[u8; 16], subject_fingerprint: &[u8; 32], role: u8, approved_at: u64) -> Vec<u8> {
    let mut m = Vec::with_capacity(16 + 32 + 1 + 8);
    m.extend_from_slice(vault_id);
    m.extend_from_slice(subject_fingerprint);
    m.push(role);
    m.extend_from_slice(&approved_at.to_be_bytes());
    m
}

pub fn approval_domain() -> &'static [u8] {
    APPROVE_DOMAIN
}

/// Where an entry stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// Approved, through a chain of valid signatures, by a device in `anchors`.
    Approved,
    /// Joined, and waiting for an existing device to approve it.
    Pending,
    Revoked,
    /// The chain does not reach a trusted device, or a signature on it is bad.
    Untrusted,
    NotInRoster,
}

/// Follow `subject`'s approval chain back to one of `anchors`.
///
/// This is the check a guardian makes before releasing anything: the requesting
/// device must be in the signed roster, not revoked, and approved — by a device
/// the guardian itself paired with, or by one that device approved, and so on,
/// every link a valid device signature.
///
/// Pre-L7 roster entries carry no signature. They are trusted only when they
/// *are* an anchor — never as a link in someone else's chain.
pub fn standing(m: &Manifest, subject: &[u8; 32], anchors: &[[u8; 32]]) -> Standing {
    let mut current = *subject;
    let mut first = true;
    for _ in 0..MAX_CHAIN {
        let Some(e) = m.device(&current) else {
            return if first { Standing::NotInRoster } else { Standing::Untrusted };
        };
        if !e.is_active() {
            return if first { Standing::Revoked } else { Standing::Untrusted };
        }
        if anchors.contains(&current) {
            return Standing::Approved;
        }
        if e.is_pending() {
            return if first { Standing::Pending } else { Standing::Untrusted };
        }
        let Ok(sig) = <[u8; 64]>::try_from(e.approval_sig.as_slice()) else {
            return Standing::Untrusted;
        };
        let msg = approval_message(&m.vault_id, &e.fingerprint(), e.role, e.approved_at);
        if crate::device::verify(&e.approved_by, APPROVE_DOMAIN, &msg, &sig).is_err() {
            return Standing::Untrusted;
        }
        if e.approved_by == current {
            // A self-signed root that is not one of the caller's anchors.
            return Standing::Untrusted;
        }
        current = e.approved_by;
        first = false;
    }
    Standing::Untrusted
}

/// The roots a vault device trusts: every self-approved, validly self-signed,
/// active entry. A guardian does not use this — it anchors on the device it
/// paired with, which is the stronger statement.
pub fn roots(m: &Manifest) -> Vec<[u8; 32]> {
    m.devices
        .iter()
        .filter(|e| e.is_active() && e.approved_by == e.pubkey)
        .filter(|e| {
            // A pre-L7 entry has no signature and is grandfathered as a root:
            // it was approved under the rules of the build that wrote it.
            if e.approval_sig.is_empty() {
                return true;
            }
            let Ok(sig) = <[u8; 64]>::try_from(e.approval_sig.as_slice()) else { return false };
            let msg = approval_message(&m.vault_id, &e.fingerprint(), e.role, e.approved_at);
            crate::device::verify(&e.pubkey, APPROVE_DOMAIN, &msg, &sig).is_ok()
        })
        .map(|e| e.pubkey)
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub format_version: u16,
    pub vault_id: [u8; 16],
    pub manifest_counter: u64,
    pub key_generation: u16,
    /// Client clock. Advisory only — nothing verifies against it.
    pub created_at: u64,
    pub author_device: [u8; 32],
    pub merkle_root: [u8; 32],
    pub leaf_count: u32,
    pub devices: Vec<DeviceEntry>,
    pub kdf: KdfParams,
    /// BLAKE3 of the previous signed envelope; all zero for the first manifest.
    pub prev_manifest_hash: [u8; 32],
}

impl Manifest {
    /// Canonical CBOR. Fixed-size map, integer keys in ascending order, no
    /// optional fields — the same rules the record format already follows, for
    /// the same reason: a signature over a re-encodable structure is not a
    /// signature over a fixed meaning.
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut w = Writer::with_capacity(256 + self.devices.len() * 80);
        w.map(11);
        w.key(1).uint(u64::from(self.format_version));
        w.key(2).bytes(&self.vault_id);
        w.key(3).uint(self.manifest_counter);
        w.key(4).uint(u64::from(self.key_generation));
        w.key(5).uint(self.created_at);
        w.key(6).bytes(&self.author_device);
        w.key(7).bytes(&self.merkle_root);
        w.key(8).uint(u64::from(self.leaf_count));
        w.key(9).array(self.devices.len());
        for d in &self.devices {
            w.map(9);
            w.key(1).bytes(&d.pubkey);
            w.key(2).text(&d.platform);
            w.key(3).uint(d.approved_at);
            w.key(4).uint(d.revoked_at);
            w.key(5).uint(u64::from(d.role));
            w.key(6).bytes(&d.dh_pub);
            w.key(7).bytes(&d.approved_by);
            w.key(8).bytes(&d.approval_sig);
            w.key(9).bytes(&d.name_enc);
        }
        w.key(10).map(3);
        w.key(1).uint(u64::from(self.kdf.mem_kib));
        w.key(2).uint(u64::from(self.kdf.iterations));
        w.key(3).uint(u64::from(self.kdf.parallelism));
        w.key(11).bytes(&self.prev_manifest_hash);
        w.into_bytes()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(VaultError::Malformed("manifest too large"));
        }
        let mut r = Reader::new(bytes);
        r.fixed_map(11)?;
        r.key(1)?;
        let format_version = u16::try_from(r.uint()?).map_err(|_| VaultError::Malformed("format version"))?;
        r.key(2)?;
        let vault_id = r.bytes_exact::<16>()?;
        r.key(3)?;
        let manifest_counter = r.uint()?;
        r.key(4)?;
        let key_generation = u16::try_from(r.uint()?).map_err(|_| VaultError::Malformed("key generation"))?;
        r.key(5)?;
        let created_at = r.uint()?;
        r.key(6)?;
        let author_device = r.bytes_exact::<32>()?;
        r.key(7)?;
        let merkle_root = r.bytes_exact::<32>()?;
        r.key(8)?;
        let leaf_count = u32::try_from(r.uint()?).map_err(|_| VaultError::Malformed("leaf count"))?;
        if leaf_count > MAX_LEAVES {
            return Err(VaultError::Malformed("leaf count"));
        }
        r.key(9)?;
        let n = r.array(MAX_DEVICES)?;
        let mut devices = Vec::with_capacity(n);
        for _ in 0..n {
            // Four fields: an L6 entry. Nine: L7. Nothing else.
            let fields = r.map(9)?;
            if fields != 4 && fields != 9 {
                return Err(VaultError::Malformed("roster entry"));
            }
            r.key(1)?;
            let pubkey = r.bytes_exact::<32>()?;
            r.key(2)?;
            let platform = r.text(64)?.to_owned();
            r.key(3)?;
            let approved_at = r.uint()?;
            r.key(4)?;
            let revoked_at = r.uint()?;
            let entry = if fields == 4 {
                // Grandfathered: approved under L6's rules, by itself.
                DeviceEntry {
                    pubkey,
                    platform,
                    approved_at,
                    revoked_at,
                    role: ROLE_DEVICE,
                    dh_pub: [0u8; 32],
                    approved_by: pubkey,
                    approval_sig: Vec::new(),
                    name_enc: Vec::new(),
                }
            } else {
                r.key(5)?;
                let role = u8::try_from(r.uint()?).map_err(|_| VaultError::Malformed("role"))?;
                if role != ROLE_DEVICE && role != ROLE_GUARDIAN {
                    return Err(VaultError::Malformed("role"));
                }
                r.key(6)?;
                let dh_pub = r.bytes_exact::<32>()?;
                r.key(7)?;
                let approved_by = r.bytes_exact::<32>()?;
                r.key(8)?;
                let approval_sig = r.bytes(64)?.to_vec();
                if !approval_sig.is_empty() && approval_sig.len() != 64 {
                    return Err(VaultError::Malformed("approval signature"));
                }
                r.key(9)?;
                let name_enc = r.bytes(256)?.to_vec();
                DeviceEntry { pubkey, platform, approved_at, revoked_at, role, dh_pub, approved_by, approval_sig, name_enc }
            };
            devices.push(entry);
        }
        r.key(10)?;
        r.fixed_map(3)?;
        r.key(1)?;
        let mem_kib = u32::try_from(r.uint()?).map_err(|_| VaultError::Malformed("kdf"))?;
        r.key(2)?;
        let iterations = u32::try_from(r.uint()?).map_err(|_| VaultError::Malformed("kdf"))?;
        r.key(3)?;
        let parallelism = u8::try_from(r.uint()?).map_err(|_| VaultError::Malformed("kdf"))?;
        r.key(11)?;
        let prev_manifest_hash = r.bytes_exact::<32>()?;
        r.finish()?;

        Ok(Self {
            format_version,
            vault_id,
            manifest_counter,
            key_generation,
            created_at,
            author_device,
            merkle_root,
            leaf_count,
            devices,
            kdf: KdfParams { mem_kib, iterations, parallelism },
            prev_manifest_hash,
        })
    }

    pub fn device(&self, pubkey: &[u8; 32]) -> Option<&DeviceEntry> {
        self.devices.iter().find(|d| &d.pubkey == pubkey)
    }
}

// ---------------------------------------------------------------- signing keys

/// The manifest signing key, derived from the VEK.
///
/// Deriving it from the VEK is what makes forgery impossible for the server: it
/// has the ciphertext and never the key. It also means the key rotates with the
/// VEK, so a manifest signed under an old generation does not verify under a new
/// one — which is the behaviour wanted, not an inconvenience.
pub fn manifest_key(vek: &Key, vault_id: &[u8; 16], key_generation: u16) -> Result<SigningKey> {
    let k = subkey(vek, vault_id, labels::MANIFEST, key_generation)?;
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(k.expose());
    Ok(SigningKey::from_bytes(&seed))
}

/// A device's own signing key, used for head attestations.
///
/// See the module header for what this does and does not prove.
pub fn device_key(vek: &Key, vault_id: &[u8; 16], device_id: &[u8; 16], key_generation: u16) -> Result<SigningKey> {
    let mut label = String::with_capacity(labels::DEVICE.len() + 33);
    label.push_str(labels::DEVICE);
    label.push('/');
    for b in device_id {
        label.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
        label.push(char::from_digit(u32::from(b & 0x0f), 16).unwrap_or('0'));
    }
    let k = subkey(vek, vault_id, &label, key_generation)?;
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(k.expose());
    Ok(SigningKey::from_bytes(&seed))
}

// ---------------------------------------------------------------- envelope

/// A signed manifest as it travels: `[manifest_bytes, signature]`.
pub fn seal(manifest: &Manifest, key: &SigningKey) -> Zeroizing<Vec<u8>> {
    let body = manifest.encode();
    let mut msg = Vec::with_capacity(MANIFEST_DOMAIN.len() + body.len());
    msg.extend_from_slice(MANIFEST_DOMAIN);
    msg.extend_from_slice(&body);
    let sig = key.sign(&msg).to_bytes();

    let mut w = Writer::with_capacity(body.len() + 80);
    w.array(2);
    w.bytes(&body);
    w.bytes(&sig);
    w.into_bytes()
}

fn split(envelope: &[u8]) -> Result<(&[u8], [u8; 64])> {
    if envelope.len() > MAX_MANIFEST_BYTES {
        return Err(VaultError::Malformed("manifest envelope too large"));
    }
    let mut r = Reader::new(envelope);
    if r.array(2)? != 2 {
        return Err(VaultError::Malformed("manifest envelope"));
    }
    let body = r.bytes(MAX_MANIFEST_BYTES)?;
    let sig = r.bytes_exact::<64>()?;
    r.finish()?;
    Ok((body, sig))
}

/// The key generation a stored envelope claims. Read from this device's own
/// copy of the last manifest it verified, never from the server's say-so.
pub fn envelope_key_generation(envelope: &[u8]) -> Result<u16> {
    let (body, _) = split(envelope)?;
    Ok(Manifest::decode(body)?.key_generation)
}

/// BLAKE3 of a whole signed envelope. This is what `prev_manifest_hash` names
/// and what a head attestation commits to.
pub fn envelope_hash(envelope: &[u8]) -> [u8; 32] {
    *blake3::hash(envelope).as_bytes()
}

// ---------------------------------------------------------------- verification

/// The head a client last accepted.
///
/// Held outside the synced database. If the server could roll this back along
/// with everything else, every check below would be circular.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Head {
    pub counter: u64,
    pub envelope_hash: [u8; 32],
}

/// What the caller knows locally, against which the server's claim is checked.
pub struct Expect<'a> {
    pub vault_id: &'a [u8; 16],
    /// The key generation of the last manifest this device verified — the floor
    /// for V5. Not the device's own current generation: straight after a
    /// rotation that is one ahead of every manifest on the server, until this
    /// device publishes the first manifest of the new generation.
    pub key_generation: u16,
    pub our_device: &'a [u8; 32],
    /// None on the very first sync.
    pub last_seen: Option<Head>,
    /// Every object the client will hold once the delta is applied.
    pub local_leaves: &'a [Leaf],
    /// Objects the client held as live *before* this sync (V10).
    pub live_before: &'a [([u8; 16], ObjectKind)],
    /// The exact bytes of the last envelope, when the counter is unchanged (V3).
    pub last_seen_envelope: Option<&'a [u8]>,
    /// This device's pre-L7 key, if it had one. Accepted in V8 exactly as its
    /// current key is, so the first L7 sync can find itself in an L6 roster and
    /// then replace that entry with its new key.
    pub our_legacy_device: Option<[u8; 32]>,
    /// Relax V8 for a device meeting this vault for the first time.
    ///
    /// A device that has just unlocked the vault from the server holds the VEK,
    /// and the roster cannot contain it yet because it did not exist when the
    /// last manifest was signed. Refusing would mean a vault could never be
    /// recovered onto a new machine — the exact case the server copy exists for.
    ///
    /// What this concedes: anyone with the passphrase can enrol a device without
    /// an existing device approving it. They could also just read the vault, so
    /// against that adversary nothing is lost. It does mean the roster is a
    /// record of enrolment, not a control on it; the SAS ceremony that makes it
    /// a control needs a second device and is listed as outstanding work.
    ///
    /// The caller sets this only when it has no stored head at all. Once a head
    /// exists, a manifest that drops this device is an attack and fails V8.
    pub first_contact: bool,
}

/// Run V1–V11 (Part IV §3). Any failure rejects the whole response: there is no
/// partial acceptance, because a partially-applied lie is still a lie.
///
/// V11 is not here — it is enforced where it has to be, in the decryption path,
/// by building the AAD from the manifest's `(object_id, revision,
/// key_generation)` rather than from anything the server sent alongside the
/// ciphertext. `Verified::leaf_for` is how a caller gets those values.
pub fn verify(envelope: &[u8], keys: &[VerifyingKey], e: &Expect<'_>) -> Result<Verified> {
    let (body, sig) = split(envelope)?;

    // V1 — the signature, before anything in the body is believed. Any of the
    // vault's legitimate signing keys will do (see `Session::manifest_verifiers`);
    // every one of them needs the VEK, which the server never has.
    let mut msg = Vec::with_capacity(MANIFEST_DOMAIN.len() + body.len());
    msg.extend_from_slice(MANIFEST_DOMAIN);
    msg.extend_from_slice(body);
    let signature = Signature::from_bytes(&sig);
    if !keys.iter().any(|k| k.verify_strict(&msg, &signature).is_ok()) {
        return Err(VaultError::IntegrityFailed("V1"));
    }

    let m = Manifest::decode(body)?;
    if m.format_version != MANIFEST_FORMAT_VERSION {
        return Err(VaultError::UnsupportedVersion);
    }

    // V2 — this manifest is for our vault.
    if &m.vault_id != e.vault_id {
        return Err(VaultError::IntegrityFailed("V2"));
    }

    // V3 — the counter only goes up. Equality is allowed only when the envelope
    // is byte-identical to the one already accepted: a re-delivery, not a replay.
    if let Some(last) = e.last_seen {
        if m.manifest_counter < last.counter {
            return Err(VaultError::IntegrityFailed("V3"));
        }
        if m.manifest_counter == last.counter {
            let same = e.last_seen_envelope.is_some_and(|prev| prev == envelope);
            if !same {
                return Err(VaultError::IntegrityFailed("V3"));
            }
        }
        // V4 — the chain links to what we last saw. Only checked for the
        // immediate successor; a gap is walked by the caller (Part IV §4).
        if m.manifest_counter == last.counter + 1 && m.prev_manifest_hash != last.envelope_hash {
            return Err(VaultError::IntegrityFailed("V4"));
        }
    }

    // V5 — key generation never goes backwards from the last manifest seen.
    if m.key_generation < e.key_generation {
        return Err(VaultError::IntegrityFailed("V5"));
    }

    // V6 — KDF parameters still meet the floor. A manifest is signed by a client;
    // a compromised one could publish weakened parameters, and this refuses them.
    m.kdf.validate().map_err(|_| VaultError::IntegrityFailed("V6"))?;

    // V7 — the author is a device we know and have not revoked.
    match m.device(&m.author_device) {
        Some(d) if d.is_active() => {}
        _ => return Err(VaultError::IntegrityFailed("V7")),
    }

    // V8 — and so are we. A roster we have been quietly removed from is an attack;
    // a roster that has never heard of us is a device that has just been set up.
    let ours = m.device(e.our_device).or_else(|| e.our_legacy_device.as_ref().and_then(|k| m.device(k)));
    match ours {
        Some(d) if d.is_active() => {}
        Some(_) => return Err(VaultError::IntegrityFailed("V8")),
        None if e.first_contact => {}
        None => return Err(VaultError::IntegrityFailed("V8")),
    }

    // V9 — the root we compute over what we hold equals the root that was signed.
    // This is the check that catches withholding: an omitted object is a missing
    // leaf, and a missing leaf is a different root.
    if merkle_root(e.local_leaves) != m.merkle_root {
        return Err(VaultError::IntegrityFailed("V9"));
    }
    if e.local_leaves.len() != m.leaf_count as usize {
        return Err(VaultError::IntegrityFailed("V9"));
    }

    // V10 — nothing we held has simply vanished. A real deletion arrives as a
    // signed tombstone leaf; silence does not count as one.
    for (id, kind) in e.live_before {
        let still_there = e.local_leaves.iter().any(|l| &l.id == id && l.kind == *kind);
        if !still_there {
            return Err(VaultError::IntegrityFailed("V10"));
        }
    }

    Ok(Verified { manifest: m, envelope_hash: envelope_hash(envelope) })
}

/// Public metadata only: a verified manifest and the hash of its envelope.
/// Nothing here is secret, so a derived `Debug` is safe — unlike anything
/// holding a key.
/// Check a manifest's signature and vault, and decode it — nothing else.
///
/// For *displaying* a roster the caller has already accepted through the full
/// V1–V10 path. It must not be used to accept a manifest.
pub fn verify_signature_only(envelope: &[u8], keys: &[VerifyingKey], vault_id: &[u8; 16]) -> Result<Manifest> {
    let (body, sig) = split(envelope)?;
    let mut msg = Vec::with_capacity(MANIFEST_DOMAIN.len() + body.len());
    msg.extend_from_slice(MANIFEST_DOMAIN);
    msg.extend_from_slice(body);
    let signature = Signature::from_bytes(&sig);
    if !keys.iter().any(|k| k.verify_strict(&msg, &signature).is_ok()) {
        return Err(VaultError::IntegrityFailed("V1"));
    }
    let m = Manifest::decode(body)?;
    if &m.vault_id != vault_id {
        return Err(VaultError::IntegrityFailed("V2"));
    }
    Ok(m)
}

/// Verify a manifest as a guardian does: signature, vault, counter, chain. No
/// leaf set — a guardian holds no objects — so V9 and V10 do not apply.
pub fn verify_for_guardian(
    envelope: &[u8],
    identity: &VerifyingKey,
    vault_id: &[u8; 16],
    last_counter: u64,
) -> Result<Verified> {
    let (body, sig) = split(envelope)?;
    let mut msg = Vec::with_capacity(MANIFEST_DOMAIN.len() + body.len());
    msg.extend_from_slice(MANIFEST_DOMAIN);
    msg.extend_from_slice(body);
    identity
        .verify_strict(&msg, &Signature::from_bytes(&sig))
        .map_err(|_| VaultError::IntegrityFailed("V1"))?;
    let m = Manifest::decode(body)?;
    if &m.vault_id != vault_id {
        return Err(VaultError::IntegrityFailed("V2"));
    }
    // Rollback: a guardian remembers the newest manifest it has accepted, so a
    // server cannot hand it an old roster in which a revoked device was active.
    if m.manifest_counter < last_counter {
        return Err(VaultError::IntegrityFailed("V3"));
    }
    Ok(Verified { manifest: m, envelope_hash: envelope_hash(envelope) })
}

#[derive(Debug)]
pub struct Verified {
    pub manifest: Manifest,
    pub envelope_hash: [u8; 32],
}

impl Verified {
    pub fn head(&self) -> Head {
        Head { counter: self.manifest.manifest_counter, envelope_hash: self.envelope_hash }
    }
}

// ---------------------------------------------------------------- attestations

/// What a device publishes after a successful sync, so other devices can check
/// they are being shown the same history (Part IV §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attestation {
    pub device_pubkey: [u8; 32],
    pub manifest_counter: u64,
    pub envelope_hash: [u8; 32],
    pub attested_at: u64,
}

impl Attestation {
    fn message(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(128);
        w.map(4);
        w.key(1).bytes(&self.device_pubkey);
        w.key(2).uint(self.manifest_counter);
        w.key(3).bytes(&self.envelope_hash);
        w.key(4).uint(self.attested_at);
        let body = w.into_bytes();

        let mut msg = Vec::with_capacity(HEAD_DOMAIN.len() + body.len());
        msg.extend_from_slice(HEAD_DOMAIN);
        msg.extend_from_slice(&body);
        msg
    }

    pub fn sign(&self, key: &SigningKey) -> [u8; 64] {
        key.sign(&self.message()).to_bytes()
    }

    /// Sign with a device's own identity key (L7). The same bytes are signed as
    /// by [`Attestation::sign`] — the domain is already inside `message()` — so
    /// verification is unchanged.
    pub fn sign_device(&self, keys: &crate::device::DeviceKeys) -> [u8; 64] {
        keys.sign(b"", &self.message())
    }

    pub fn verify(&self, signature: &[u8; 64]) -> Result<()> {
        let key = VerifyingKey::from_bytes(&self.device_pubkey)
            .map_err(|_| VaultError::IntegrityFailed("F0"))?;
        key.verify(&self.message(), &Signature::from_bytes(signature))
            .map_err(|_| VaultError::IntegrityFailed("F0"))
    }
}

/// F1–F3 (Part IV §4).
///
/// `ours` is what this device published; `others` is every attestation the
/// server returned, each already signature-checked.
pub fn check_fork(ours: &Attestation, ours_echoed: Option<&Attestation>, others: &[Attestation]) -> Result<()> {
    // F3 — the server echoes our own attestation back unchanged. A server that
    // suppresses or rewrites it is hiding our head from the other devices, which
    // is the first move in maintaining a fork.
    match ours_echoed {
        Some(echo) if echo == ours => {}
        Some(_) => return Err(VaultError::IntegrityFailed("F3")),
        None => return Err(VaultError::IntegrityFailed("F3")),
    }

    // F1 — two devices at the same counter must have seen the same bytes.
    for a in others {
        for b in others {
            if a.manifest_counter == b.manifest_counter && a.envelope_hash != b.envelope_hash {
                return Err(VaultError::IntegrityFailed("F1"));
            }
        }
        if a.manifest_counter == ours.manifest_counter && a.envelope_hash != ours.envelope_hash {
            return Err(VaultError::IntegrityFailed("F1"));
        }
    }
    Ok(())
}

/// F2, checked where the chain is available: an attestation at a lower counter
/// must be an ancestor of the head we accepted.
///
/// `chain` is the hashes of the envelopes from the lower counter up to ours, in
/// order. The caller supplies it because only it can fetch old manifests.
pub fn check_ancestry(lower: &Attestation, head: &Head, chain: &[(u64, [u8; 32])]) -> Result<()> {
    if lower.manifest_counter > head.counter {
        // The other device is ahead of us; nothing to prove here, and it will run
        // this check from its own side.
        return Ok(());
    }
    if lower.manifest_counter == head.counter {
        return if lower.envelope_hash == head.envelope_hash {
            Ok(())
        } else {
            Err(VaultError::IntegrityFailed("F1"))
        };
    }
    let found = chain
        .iter()
        .any(|(counter, hash)| *counter == lower.manifest_counter && *hash == lower.envelope_hash);
    if found {
        Ok(())
    } else {
        Err(VaultError::IntegrityFailed("F2"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::DeviceKeys;
    use crate::secret::SecretKey;

    /// The tests were written against a single signing key. `verify` now takes
    /// every key a vault may legitimately sign with; this keeps them readable.
    fn verify(envelope: &[u8], key: &SigningKey, e: &Expect<'_>) -> Result<Verified> {
        super::verify(envelope, &[key.verifying_key()], e)
    }

    fn entry(pubkey: [u8; 32], revoked_at: u64) -> DeviceEntry {
        DeviceEntry {
            pubkey,
            platform: "web".into(),
            approved_at: 1,
            revoked_at,
            role: ROLE_DEVICE,
            dh_pub: [0u8; 32],
            approved_by: pubkey,
            approval_sig: Vec::new(),
            name_enc: Vec::new(),
        }
    }

    fn leaf(id: u8, revision: u64, tomb: bool) -> Leaf {
        Leaf {
            kind: ObjectKind::Record,
            id: [id; 16],
            revision,
            is_tombstone: tomb,
            content_hash: [id.wrapping_add(1); 32],
        }
    }

    fn vek() -> Key {
        SecretKey::from_slice(&[7u8; 32]).unwrap()
    }

    const VAULT: [u8; 16] = [9u8; 16];

    fn roster(device: [u8; 32]) -> Vec<DeviceEntry> {
        vec![entry(device, 0)]
    }

    fn manifest(counter: u64, leaves: &[Leaf], device: [u8; 32], prev: [u8; 32]) -> Manifest {
        Manifest {
            format_version: MANIFEST_FORMAT_VERSION,
            vault_id: VAULT,
            manifest_counter: counter,
            key_generation: 1,
            created_at: 1_700_000_000,
            author_device: device,
            merkle_root: merkle_root(leaves),
            leaf_count: leaves.len() as u32,
            devices: roster(device),
            kdf: KdfParams::DESKTOP_2026,
            prev_manifest_hash: prev,
        }
    }

    fn expect<'a>(device: &'a [u8; 32], leaves: &'a [Leaf], last: Option<Head>) -> Expect<'a> {
        Expect {
            vault_id: &VAULT,
            key_generation: 1,
            our_device: device,
            last_seen: last,
            local_leaves: leaves,
            live_before: &[],
            last_seen_envelope: None,
            our_legacy_device: None,
            first_contact: false,
        }
    }

    // ------------------------------------------------ approvals (L7, Part III §4)

    /// A roster entry for `dev`, approved by `approver` with a real signature.
    fn approved(dev: &DeviceKeys, approver: &DeviceKeys, role: u8) -> DeviceEntry {
        let fp = dev.fingerprint();
        let msg = approval_message(&VAULT, &fp, role, 10);
        DeviceEntry {
            pubkey: dev.sign_public(),
            platform: "web".into(),
            approved_at: 10,
            revoked_at: 0,
            role,
            dh_pub: dev.dh_public(),
            approved_by: approver.sign_public(),
            approval_sig: approver.sign(approval_domain(), &msg).to_vec(),
            name_enc: Vec::new(),
        }
    }

    fn roster_manifest(devices: Vec<DeviceEntry>) -> Manifest {
        let mut m = manifest(1, &[], devices[0].pubkey, [0; 32]);
        m.devices = devices;
        m
    }

    #[test]
    fn a_chain_of_approvals_reaches_the_anchor() {
        let root = DeviceKeys::generate().unwrap();
        let b = DeviceKeys::generate().unwrap();
        let c = DeviceKeys::generate().unwrap();
        let m = roster_manifest(vec![approved(&root, &root, ROLE_DEVICE), approved(&b, &root, ROLE_DEVICE), approved(&c, &b, ROLE_DEVICE)]);

        // A guardian that paired with `root` trusts c, through b.
        assert_eq!(standing(&m, &c.sign_public(), &[root.sign_public()]), Standing::Approved);
        assert_eq!(roots(&m), vec![root.sign_public()]);
    }

    #[test]
    fn a_pending_device_is_not_approved() {
        let root = DeviceKeys::generate().unwrap();
        let newcomer = DeviceKeys::generate().unwrap();
        let mut pending = approved(&newcomer, &root, ROLE_DEVICE);
        pending.approved_by = [0u8; 32];
        pending.approval_sig.clear();
        let m = roster_manifest(vec![approved(&root, &root, ROLE_DEVICE), pending]);
        assert_eq!(standing(&m, &newcomer.sign_public(), &[root.sign_public()]), Standing::Pending);
    }

    /// The attack approvals exist to stop: someone with the vault key writes
    /// themselves into the roster as "approved by" a real device, without that
    /// device's signature.
    #[test]
    fn a_forged_approval_is_not_trusted() {
        let root = DeviceKeys::generate().unwrap();
        let intruder = DeviceKeys::generate().unwrap();
        let mut forged = approved(&intruder, &intruder, ROLE_DEVICE);
        forged.approved_by = root.sign_public(); // claims root, signed by itself
        let m = roster_manifest(vec![approved(&root, &root, ROLE_DEVICE), forged]);
        assert_eq!(standing(&m, &intruder.sign_public(), &[root.sign_public()]), Standing::Untrusted);
    }

    /// A self-rooted chain that does not reach the guardian's anchor — a second
    /// "first device" invented by someone with the passphrase — is not trusted.
    #[test]
    fn a_chain_to_a_different_root_is_not_trusted() {
        let real = DeviceKeys::generate().unwrap();
        let fake_root = DeviceKeys::generate().unwrap();
        let minion = DeviceKeys::generate().unwrap();
        let m = roster_manifest(vec![
            approved(&real, &real, ROLE_DEVICE),
            approved(&fake_root, &fake_root, ROLE_DEVICE),
            approved(&minion, &fake_root, ROLE_DEVICE),
        ]);
        assert_eq!(standing(&m, &minion.sign_public(), &[real.sign_public()]), Standing::Untrusted);
    }

    #[test]
    fn revocation_breaks_the_chain_through_it() {
        let root = DeviceKeys::generate().unwrap();
        let b = DeviceKeys::generate().unwrap();
        let c = DeviceKeys::generate().unwrap();
        let mut b_entry = approved(&b, &root, ROLE_DEVICE);
        b_entry.revoked_at = 99;
        let m = roster_manifest(vec![approved(&root, &root, ROLE_DEVICE), b_entry, approved(&c, &b, ROLE_DEVICE)]);
        assert_eq!(standing(&m, &b.sign_public(), &[root.sign_public()]), Standing::Revoked);
        assert_eq!(standing(&m, &c.sign_public(), &[root.sign_public()]), Standing::Untrusted);
    }

    /// An approval is for one role. A device approval cannot be re-labelled as a
    /// guardian approval.
    #[test]
    fn an_approval_is_bound_to_its_role() {
        let root = DeviceKeys::generate().unwrap();
        let b = DeviceKeys::generate().unwrap();
        let mut promoted = approved(&b, &root, ROLE_DEVICE);
        promoted.role = ROLE_GUARDIAN;
        let m = roster_manifest(vec![approved(&root, &root, ROLE_DEVICE), promoted]);
        assert_eq!(standing(&m, &b.sign_public(), &[root.sign_public()]), Standing::Untrusted);
    }

    /// Swapping a device's exchange key after approval — the key guarded items
    /// are wrapped to — invalidates the approval, because the signature covers
    /// the fingerprint of both keys.
    #[test]
    fn an_approval_is_bound_to_both_keys() {
        let root = DeviceKeys::generate().unwrap();
        let g = DeviceKeys::generate().unwrap();
        let mitm = DeviceKeys::generate().unwrap();
        let mut swapped = approved(&g, &root, ROLE_GUARDIAN);
        swapped.dh_pub = mitm.dh_public();
        let m = roster_manifest(vec![approved(&root, &root, ROLE_DEVICE), swapped]);
        assert_eq!(standing(&m, &g.sign_public(), &[root.sign_public()]), Standing::Untrusted);
    }

    #[test]
    fn a_roster_round_trips_and_old_entries_still_decode() {
        let root = DeviceKeys::generate().unwrap();
        let g = DeviceKeys::generate().unwrap();
        let m = roster_manifest(vec![approved(&root, &root, ROLE_DEVICE), approved(&g, &root, ROLE_GUARDIAN)]);
        let back = Manifest::decode(&m.encode()).unwrap();
        assert_eq!(back, m);

        // An L6 entry — four fields — decodes as a grandfathered self-approved device.
        let mut w = Writer::with_capacity(64);
        w.map(4).key(1).bytes(&[5u8; 32]).key(2).text("web").key(3).uint(1).key(4).uint(0);
        let mut old = manifest(1, &[], [5u8; 32], [0; 32]);
        old.devices.clear();
        let mut body = old.encode().to_vec();
        // Replace the empty roster (0x80, array of 0) with one L6 entry.
        let pos = body.windows(2).position(|x| x == [0x09, 0x80]).expect("roster key") + 1;
        body[pos] = 0x81;
        let entry = w.into_bytes();
        body.splice(pos + 1..pos + 1, entry.iter().copied());
        let decoded = Manifest::decode(&body).unwrap();
        assert_eq!(decoded.devices[0].approved_by, [5u8; 32]);
        assert_eq!(decoded.devices[0].role, ROLE_DEVICE);
    }

    #[test]
    fn a_guardian_verifies_with_the_identity_key_alone() {
        let key = manifest_key(&vek(), &VAULT, 1).unwrap();
        let device = key.verifying_key().to_bytes();
        let env = seal(&manifest(5, &[], device, [0; 32]), &key);

        assert!(verify_for_guardian(&env, &key.verifying_key(), &VAULT, 4).is_ok());
        assert_eq!(
            verify_for_guardian(&env, &key.verifying_key(), &VAULT, 6).unwrap_err(),
            VaultError::IntegrityFailed("V3"),
            "a guardian accepted an older roster",
        );
        let other = manifest_key(&vek(), &VAULT, 2).unwrap();
        assert!(verify_for_guardian(&env, &other.verifying_key(), &VAULT, 0).is_err());
    }

    /// V5's floor is the last manifest seen, not the device's own key. Found by
    /// the L7 drill: a device that had just rotated to generation 2 refused the
    /// server's generation-1 manifest as a rollback — and so could never publish
    /// the first manifest of generation 2.
    #[test]
    fn key_generation_is_checked_against_the_last_manifest_seen() {
        let key = manifest_key(&vek(), &VAULT, 1).unwrap();
        let device = key.verifying_key().to_bytes();
        let env = seal(&manifest(1, &[], device, [0; 32]), &key);
        assert_eq!(envelope_key_generation(&env).unwrap(), 1);

        let mut e = expect(&device, &[], None);
        e.key_generation = 1; // the last manifest seen was generation 1
        assert!(verify(&env, &key, &e).is_ok(), "a manifest of the generation last seen was refused");

        e.key_generation = 2; // a generation-2 manifest was seen before
        assert_eq!(verify(&env, &key, &e).unwrap_err(), VaultError::IntegrityFailed("V5"));
    }

    #[test]
    fn round_trips_and_verifies() {
        let key = manifest_key(&vek(), &VAULT, 1).unwrap();
        let device = key.verifying_key().to_bytes();
        let leaves = [leaf(1, 1, false), leaf(2, 3, false)];
        let env = seal(&manifest(1, &leaves, device, [0; 32]), &key);

        let v = verify(&env, &key, &expect(&device, &leaves, None)).unwrap();
        assert_eq!(v.manifest.manifest_counter, 1);
        assert_eq!(v.manifest.leaf_count, 2);

        // Encoding is stable: re-encoding the decoded manifest gives the same bytes.
        let (body, _) = split(&env).unwrap();
        assert_eq!(&*Manifest::decode(body).unwrap().encode(), body);
    }

    #[test]
    fn a_tampered_manifest_fails_v1() {
        let key = manifest_key(&vek(), &VAULT, 1).unwrap();
        let device = key.verifying_key().to_bytes();
        let leaves = [leaf(1, 1, false)];
        let mut env = seal(&manifest(1, &leaves, device, [0; 32]), &key).to_vec();
        let last = env.len() - 1;
        env[last] ^= 1;
        assert_eq!(
            verify(&env, &key, &expect(&device, &leaves, None)).unwrap_err(),
            VaultError::IntegrityFailed("V1"),
        );
    }

    /// The point of the whole module: a server that omits an object from the
    /// sync response produces a leaf set with a different root.
    #[test]
    fn withholding_an_object_fails_v9() {
        let key = manifest_key(&vek(), &VAULT, 1).unwrap();
        let device = key.verifying_key().to_bytes();
        let all = [leaf(1, 1, false), leaf(2, 1, false), leaf(3, 1, false)];
        let env = seal(&manifest(1, &all, device, [0; 32]), &key);

        // The client received only two of the three.
        let withheld = [all[0], all[2]];
        assert_eq!(
            verify(&env, &key, &expect(&device, &withheld, None)).unwrap_err(),
            VaultError::IntegrityFailed("V9"),
        );
    }

    #[test]
    fn a_silent_deletion_fails_v10() {
        let key = manifest_key(&vek(), &VAULT, 1).unwrap();
        let device = key.verifying_key().to_bytes();
        let now = [leaf(1, 1, false)];
        let env = seal(&manifest(1, &now, device, [0; 32]), &key);

        let mut e = expect(&device, &now, None);
        let before = [([2u8; 16], ObjectKind::Record)];
        e.live_before = &before;
        assert_eq!(verify(&env, &key, &e).unwrap_err(), VaultError::IntegrityFailed("V10"));
    }

    /// And the legitimate version of the same thing passes, because a tombstone
    /// is a leaf. If this test ever fails, deletion has stopped working.
    #[test]
    fn a_signed_tombstone_is_an_acceptable_deletion() {
        let key = manifest_key(&vek(), &VAULT, 1).unwrap();
        let device = key.verifying_key().to_bytes();
        let now = [leaf(1, 1, false), leaf(2, 2, true)];
        let env = seal(&manifest(1, &now, device, [0; 32]), &key);

        let mut e = expect(&device, &now, None);
        let before = [([2u8; 16], ObjectKind::Record)];
        e.live_before = &before;
        assert!(verify(&env, &key, &e).is_ok());
    }

    #[test]
    fn replaying_an_old_manifest_fails_v3() {
        let key = manifest_key(&vek(), &VAULT, 1).unwrap();
        let device = key.verifying_key().to_bytes();
        let leaves = [leaf(1, 1, false)];

        let first = seal(&manifest(1, &leaves, device, [0; 32]), &key);
        let head1 = Head { counter: 1, envelope_hash: envelope_hash(&first) };
        let second = seal(&manifest(2, &leaves, device, head1.envelope_hash), &key);
        let head2 = Head { counter: 2, envelope_hash: envelope_hash(&second) };

        // Both are correctly signed. The old one is still refused.
        assert!(verify(&second, &key, &expect(&device, &leaves, Some(head1))).is_ok());
        assert_eq!(
            verify(&first, &key, &expect(&device, &leaves, Some(head2))).unwrap_err(),
            VaultError::IntegrityFailed("V3"),
        );
    }

    #[test]
    fn a_broken_chain_fails_v4() {
        let key = manifest_key(&vek(), &VAULT, 1).unwrap();
        let device = key.verifying_key().to_bytes();
        let leaves = [leaf(1, 1, false)];
        let first = seal(&manifest(1, &leaves, device, [0; 32]), &key);
        let head1 = Head { counter: 1, envelope_hash: envelope_hash(&first) };

        // Counter 2, but pointing at something else entirely.
        let forged = seal(&manifest(2, &leaves, device, [0xaa; 32]), &key);
        assert_eq!(
            verify(&forged, &key, &expect(&device, &leaves, Some(head1))).unwrap_err(),
            VaultError::IntegrityFailed("V4"),
        );
    }

    #[test]
    fn an_identical_redelivery_is_not_a_replay() {
        let key = manifest_key(&vek(), &VAULT, 1).unwrap();
        let device = key.verifying_key().to_bytes();
        let leaves = [leaf(1, 1, false)];
        let env = seal(&manifest(1, &leaves, device, [0; 32]), &key);
        let head = Head { counter: 1, envelope_hash: envelope_hash(&env) };

        let mut e = expect(&device, &leaves, Some(head));
        e.last_seen_envelope = Some(&env);
        assert!(verify(&env, &key, &e).is_ok(), "a retry of the same sync must not look like an attack");

        // But the same counter with different bytes is exactly an attack.
        let different = [leaf(9, 1, false)];
        let other = seal(&manifest(1, &different, device, [0; 32]), &key);
        let mut e = expect(&device, &different, Some(head));
        e.last_seen_envelope = Some(&env);
        assert_eq!(verify(&other, &key, &e).unwrap_err(), VaultError::IntegrityFailed("V3"));
    }

    #[test]
    fn a_roster_we_are_missing_from_fails_v8() {
        let key = manifest_key(&vek(), &VAULT, 1).unwrap();
        let author = key.verifying_key().to_bytes();
        let leaves = [leaf(1, 1, false)];
        let env = seal(&manifest(1, &leaves, author, [0; 32]), &key);

        let stranger = [0x55u8; 32];
        assert_eq!(
            verify(&env, &key, &expect(&stranger, &leaves, None)).unwrap_err(),
            VaultError::IntegrityFailed("V8"),
        );
    }

    /// Recovery onto a new machine must keep working: a device meeting the vault
    /// for the first time is not yet in the roster and cannot be.
    #[test]
    fn a_brand_new_device_may_enrol_itself_on_first_contact() {
        let key = manifest_key(&vek(), &VAULT, 1).unwrap();
        let author = key.verifying_key().to_bytes();
        let leaves = [leaf(1, 1, false)];
        let env = seal(&manifest(1, &leaves, author, [0; 32]), &key);

        let newcomer = [0x55u8; 32];
        let mut e = expect(&newcomer, &leaves, None);
        e.first_contact = true;
        assert!(verify(&env, &key, &e).is_ok());

        // But only on first contact. Once this device has a head, being dropped
        // from the roster is an attack again.
        let head = Head { counter: 1, envelope_hash: envelope_hash(&env) };
        let mut e = expect(&newcomer, &leaves, Some(head));
        e.last_seen_envelope = Some(&env);
        e.first_contact = false;
        assert_eq!(verify(&env, &key, &e).unwrap_err(), VaultError::IntegrityFailed("V8"));
    }

    /// And an explicit revocation is never waved through, first contact or not.
    #[test]
    fn a_revoked_device_cannot_re_enrol_itself() {
        let key = manifest_key(&vek(), &VAULT, 1).unwrap();
        let author = key.verifying_key().to_bytes();
        let leaves = [leaf(1, 1, false)];
        let banished = [0x55u8; 32];
        let mut m = manifest(1, &leaves, author, [0; 32]);
        m.devices.push(entry(banished, 5));
        let env = seal(&m, &key);

        let mut e = expect(&banished, &leaves, None);
        e.first_contact = true;
        assert_eq!(verify(&env, &key, &e).unwrap_err(), VaultError::IntegrityFailed("V8"));
    }

    #[test]
    fn a_revoked_author_fails_v7() {
        let key = manifest_key(&vek(), &VAULT, 1).unwrap();
        let device = key.verifying_key().to_bytes();
        let leaves = [leaf(1, 1, false)];
        let mut m = manifest(1, &leaves, device, [0; 32]);
        m.devices[0].revoked_at = 99;
        let env = seal(&m, &key);
        assert_eq!(
            verify(&env, &key, &expect(&device, &leaves, None)).unwrap_err(),
            VaultError::IntegrityFailed("V7"),
        );
    }

    #[test]
    fn a_manifest_for_another_vault_fails_v2() {
        let key = manifest_key(&vek(), &VAULT, 1).unwrap();
        let device = key.verifying_key().to_bytes();
        let leaves = [leaf(1, 1, false)];
        let mut m = manifest(1, &leaves, device, [0; 32]);
        m.vault_id = [1u8; 16];
        let env = seal(&m, &key);
        assert_eq!(
            verify(&env, &key, &expect(&device, &leaves, None)).unwrap_err(),
            VaultError::IntegrityFailed("V2"),
        );
    }

    #[test]
    fn weakened_kdf_parameters_fail_v6() {
        let key = manifest_key(&vek(), &VAULT, 1).unwrap();
        let device = key.verifying_key().to_bytes();
        let leaves = [leaf(1, 1, false)];
        let mut m = manifest(1, &leaves, device, [0; 32]);
        m.kdf.mem_kib = 8; // below the floor
        let env = seal(&m, &key);
        assert_eq!(
            verify(&env, &key, &expect(&device, &leaves, None)).unwrap_err(),
            VaultError::IntegrityFailed("V6"),
        );
    }

    #[test]
    fn a_manifest_signed_under_another_generation_does_not_verify() {
        let v = vek();
        let key1 = manifest_key(&v, &VAULT, 1).unwrap();
        let key2 = manifest_key(&v, &VAULT, 2).unwrap();
        assert_ne!(key1.to_bytes(), key2.to_bytes(), "the signing key must rotate with the VEK");

        let device = key1.verifying_key().to_bytes();
        let leaves = [leaf(1, 1, false)];
        let env = seal(&manifest(1, &leaves, device, [0; 32]), &key1);
        assert_eq!(
            verify(&env, &key2, &expect(&device, &leaves, None)).unwrap_err(),
            VaultError::IntegrityFailed("V1"),
        );
    }

    /// The odd-node rule. If the last leaf were duplicated instead of promoted,
    /// a three-leaf set and a four-leaf set could share a root.
    #[test]
    fn an_odd_leaf_is_promoted_not_duplicated() {
        let three = [leaf(1, 1, false), leaf(2, 1, false), leaf(3, 1, false)];
        let four = [leaf(1, 1, false), leaf(2, 1, false), leaf(3, 1, false), leaf(3, 1, false)];
        assert_ne!(merkle_root(&three), merkle_root(&four));
    }

    #[test]
    fn the_root_does_not_depend_on_the_order_objects_arrive_in() {
        let a = [leaf(3, 1, false), leaf(1, 1, false), leaf(2, 1, false)];
        let b = [leaf(1, 1, false), leaf(2, 1, false), leaf(3, 1, false)];
        assert_eq!(merkle_root(&a), merkle_root(&b));
    }

    #[test]
    fn every_field_of_a_leaf_is_committed_to() {
        let base = leaf(1, 1, false);
        let mut revision = base;
        revision.revision = 2;
        let mut tomb = base;
        tomb.is_tombstone = true;
        let mut content = base;
        content.content_hash = [0xff; 32];
        let mut kind = base;
        kind.kind = ObjectKind::File;

        for other in [revision, tomb, content, kind] {
            assert_ne!(base.hash(), other.hash());
            assert_ne!(merkle_root(&[base]), merkle_root(&[other]));
        }
        // An empty vault has its own commitment, distinct from anything else.
        assert_ne!(merkle_root(&[]), merkle_root(&[base]));
    }

    #[test]
    fn attestations_detect_a_split_view() {
        let v = vek();
        let d1 = device_key(&v, &VAULT, &[1u8; 16], 1).unwrap();
        let d2 = device_key(&v, &VAULT, &[2u8; 16], 1).unwrap();
        assert_ne!(d1.to_bytes(), d2.to_bytes(), "two devices must not share a key");

        let ours = Attestation {
            device_pubkey: d1.verifying_key().to_bytes(),
            manifest_counter: 7,
            envelope_hash: [0xaa; 32],
            attested_at: 100,
        };
        let sig = ours.sign(&d1);
        assert!(ours.verify(&sig).is_ok());

        // Same counter, a different history: a proven fork.
        let theirs = Attestation {
            device_pubkey: d2.verifying_key().to_bytes(),
            manifest_counter: 7,
            envelope_hash: [0xbb; 32],
            attested_at: 100,
        };
        assert_eq!(
            check_fork(&ours, Some(&ours), &[theirs]).unwrap_err(),
            VaultError::IntegrityFailed("F1"),
        );

        // Agreeing on the same head is fine.
        let agreeing = Attestation { envelope_hash: [0xaa; 32], ..theirs };
        assert!(check_fork(&ours, Some(&ours), &[agreeing]).is_ok());
    }

    #[test]
    fn a_suppressed_self_attestation_fails_f3() {
        let d1 = device_key(&vek(), &VAULT, &[1u8; 16], 1).unwrap();
        let ours = Attestation {
            device_pubkey: d1.verifying_key().to_bytes(),
            manifest_counter: 7,
            envelope_hash: [0xaa; 32],
            attested_at: 100,
        };
        assert_eq!(check_fork(&ours, None, &[]).unwrap_err(), VaultError::IntegrityFailed("F3"));

        let rewritten = Attestation { envelope_hash: [0xcc; 32], ..ours };
        assert_eq!(
            check_fork(&ours, Some(&rewritten), &[]).unwrap_err(),
            VaultError::IntegrityFailed("F3"),
        );
    }

    #[test]
    fn an_attestation_off_the_chain_fails_f2() {
        let d = device_key(&vek(), &VAULT, &[1u8; 16], 1).unwrap();
        let head = Head { counter: 9, envelope_hash: [0x99; 32] };
        let chain = [(7u64, [0x77u8; 32]), (8u64, [0x88u8; 32])];

        let on_chain = Attestation {
            device_pubkey: d.verifying_key().to_bytes(),
            manifest_counter: 7,
            envelope_hash: [0x77; 32],
            attested_at: 1,
        };
        assert!(check_ancestry(&on_chain, &head, &chain).is_ok());

        let off_chain = Attestation { envelope_hash: [0x11; 32], ..on_chain };
        assert_eq!(
            check_ancestry(&off_chain, &head, &chain).unwrap_err(),
            VaultError::IntegrityFailed("F2"),
        );
    }

    #[test]
    fn an_attestation_signature_from_the_wrong_device_is_refused() {
        let v = vek();
        let d1 = device_key(&v, &VAULT, &[1u8; 16], 1).unwrap();
        let d2 = device_key(&v, &VAULT, &[2u8; 16], 1).unwrap();
        let a = Attestation {
            device_pubkey: d1.verifying_key().to_bytes(),
            manifest_counter: 7,
            envelope_hash: [0xaa; 32],
            attested_at: 100,
        };
        assert!(a.verify(&a.sign(&d2)).is_err(), "a signature from another device was accepted");
    }
}
