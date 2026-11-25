#![forbid(unsafe_code)]
//! An unlocked vault.
//!
//! A `Session` owns the VEK, the derived record key, and the decrypted records.
//! Dropping it zeroizes all of them — locking the vault *is* dropping the session.
//! Callers get ciphertext envelopes to persist and individual fields to render;
//! there is no accessor for any key.

use std::collections::BTreeMap;

use serde::Serialize;


use crate::error::{Result, VaultError};
use crate::guarded::{self, Policy, Secret};
use crate::header::{SecretsBlob, VaultHeader, WRAPPED_VEK_LEN};
use crate::kdf::{self, labels, KdfParams, Key};
use crate::secret::SecretKey;
use crate::file::{self, FileMetadata, FileWriter, FinishedFile};
use crate::record::{self, id_to_text, Record, RecordInput};
use crate::recovery::{self, RecoveryKey};
use zeroize::Zeroizing;
use crate::{aad, aead, rng};

const INITIAL_GENERATION: u16 = 1;

/// First byte of a resume blob (`Session::seal_resume`).
const RESUME_FORMAT: u8 = 0x01;

struct Entry {
    revision: u64,
    record: Record,
}

pub struct Session {
    header: VaultHeader,
    // The VEK is held for the subkeys derived from it: FileKEK at L4, the
    // manifest and device signing keys at L6.
    vek: Key,
    record_key: Key,
    /// Wraps each document's own content key (Part II §6).
    file_kek: Key,
    records: BTreeMap<[u8; 16], Entry>,
    files: BTreeMap<[u8; 16], FileEntry>,
    /// Shared vaults this person holds a key for (docs/ORGANIZATIONS_PLAN.md).
    shared: BTreeMap<[u8; 16], SharedVault>,
    /// The vault identity key (signs manifests) and the guard key (the vault-side
    /// half of every guarded item). Present on every open session: a vault that
    /// predates them gets them on its first unlock.
    secrets: VaultSecrets,
    /// Set when this session changed the header — creating the secrets above on
    /// an older vault, for instance — so the caller knows to persist it.
    header_dirty: bool,
}

struct VaultSecrets {
    identity: ed25519_dalek::SigningKey,
    gk: Key,
}

/// Plaintext of the secrets blob: `{0: identity seed, 1: guard key}`.
fn seal_secrets(vek: &Key, header: &VaultHeader, s: &VaultSecrets) -> Result<SecretsBlob> {
    let key = kdf::subkey(vek, &header.vault_id, labels::SECRETS, header.key_generation)?;
    let mut w = crate::cbor::Writer::with_capacity(96);
    w.map(2).key(0).bytes(&s.identity.to_bytes()).key(1).bytes(s.gk.expose());
    let plain = w.into_bytes();
    let (nonce, wrapped) = aead::seal(key.expose(), &aad::vault_secrets(&header.vault_id, header.key_generation), &plain)?;
    Ok(SecretsBlob { identity_pub: s.identity.verifying_key().to_bytes(), nonce, wrapped })
}

fn open_secrets(vek: &Key, header: &VaultHeader, blob: &SecretsBlob) -> Result<VaultSecrets> {
    let key = kdf::subkey(vek, &header.vault_id, labels::SECRETS, header.key_generation)?;
    let plain = aead::open(key.expose(), &blob.nonce, &aad::vault_secrets(&header.vault_id, header.key_generation), &blob.wrapped)?;
    let mut r = crate::cbor::Reader::new(&plain);
    r.fixed_map(2)?;
    r.key(0)?;
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&r.bytes_exact::<32>()?);
    r.key(1)?;
    let gk = SecretKey::from_slice(&r.bytes_exact::<32>()?)?;
    r.finish()?;
    let identity = ed25519_dalek::SigningKey::from_bytes(&seed);
    // The public half is stored in the clear for guardians to read. If it does
    // not match the private half, the header was assembled rather than written.
    if identity.verifying_key().to_bytes() != blob.identity_pub {
        return Err(VaultError::Malformed("vault identity does not match its public key"));
    }
    Ok(VaultSecrets { identity, gk })
}

fn fresh_secrets() -> Result<VaultSecrets> {
    let mut seed = Zeroizing::new([0u8; 32]);
    rng::fill(seed.as_mut())?;
    Ok(VaultSecrets { identity: ed25519_dalek::SigningKey::from_bytes(&seed), gk: SecretKey::random()? })
}

struct FileEntry {
    revision: u64,
    /// The generation this document's body was sealed under, which is not
    /// necessarily the vault's current one: a rotation moves the wrapping of the
    /// content key and leaves the body alone.
    key_generation: u16,
    metadata: FileMetadata,
}

/// List-view projection for a document.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileSummary {
    pub id: String,
    pub filename: String,
    pub mime_type: String,
    pub byte_length: f64,
    pub revision: u64,
    pub created_at: u64,
    pub modified_at: u64,
}

impl Drop for Session {
    fn drop(&mut self) {
        // Belt and braces: `SecretKey` and `Record` each wipe themselves on drop,
        // but locking runs this explicitly so the order is deterministic and the
        // key lifetime ends when the vault locks — not when the allocator decides.
        self.wipe();
    }
}

/// A vault opened with its recovery key, not yet usable.
///
/// Deliberately inert: it exposes nothing and does nothing except be passed to
/// [`Session::recover_finish`]. Recovery that stopped here would be a way into
/// an unchanged vault, which is the thing Part V §3 forbids.
pub struct Recovering {
    header: VaultHeader,
    vek: Key,
    /// Kept for exactly one purpose: as the guardian of last resort, it opens
    /// guarded items whose real guardians may be gone (Part IX §5, AT-61).
    rk: RecoveryKey,
}

/// One object re-encrypted under a new key generation.
pub struct Rekeyed {
    pub id: [u8; 16],
    pub revision: u64,
    pub envelope: Vec<u8>,
}

/// Everything a rotation produced, for the caller to persist.
///
/// Write the records and file headers **first** and the vault header **last**.
/// A header naming a generation whose records were never stored is a vault that
/// will not open; the reverse is merely a rotation that can be retried.
pub struct Rotated {
    pub header: Vec<u8>,
    pub key_generation: u16,
    pub records: Vec<Rekeyed>,
    pub files: Vec<Rekeyed>,
    /// The new recovery key. The only copy; show it once.
    pub recovery_key: RecoveryKey,
    /// Guarded items that a recovery returned to standard tier.
    pub downgraded: usize,
}

/// What a caller persists after a save.
pub struct Saved {
    pub id: [u8; 16],
    pub revision: u64,
    pub envelope: Vec<u8>,
}

/// List-view projection. Deliberately excludes the password and notes.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub id: String,
    pub title: String,
    pub username: String,
    pub url: String,
    pub updated_at: u64,
    pub guarded: bool,
}

/// Detail-view projection. The password is fetched separately via `reveal`, so
/// merely opening a record does not move the secret into the UI.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordView<'a> {
    pub id: String,
    pub title: &'a str,
    pub username: &'a str,
    pub url: &'a str,
    pub notes: &'a str,
    pub tags: &'a [String],
    pub has_password: bool,
    pub revision: u64,
    pub created_at: u64,
    pub updated_at: u64,
    pub guarded: bool,
}

impl Session {
    /// Create a new vault (Part II §2, §3).
    pub fn create(passphrase: &[u8], kdf_params: KdfParams, now_ms: u64) -> Result<Self> {
        rng::self_test()?;
        kdf_params.validate()?;
        let pass = kdf::normalize_passphrase(passphrase)?;

        let vault_id = rng::uuid_v7(now_ms)?;
        let salt: [u8; kdf::SALT_LEN] = rng::array()?;
        let generation = INITIAL_GENERATION;

        let mk = kdf::master_key(&pass, &salt, &kdf_params)?;
        let kek = kdf::subkey(&mk, &vault_id, labels::KEK, generation)?;
        drop(mk);

        // The VEK is random, never derived from the passphrase: a passphrase change
        // re-wraps it instead of re-encrypting the vault.
        let vek = SecretKey::random()?;
        let aad = aad::wrapped_vek(&vault_id, generation, &kdf_params);
        let (nonce, ct) = aead::seal(kek.expose(), &aad, vek.expose())?;
        let wrapped_vek: [u8; WRAPPED_VEK_LEN] =
            ct.try_into().map_err(|_| VaultError::Malformed("wrapped key length"))?;

        let header = VaultHeader {
            vault_id,
            key_generation: generation,
            kdf: kdf_params,
            salt,
            wrapped_vek_nonce: nonce,
            wrapped_vek,
            created_at: now_ms,
            recovery: None,
            recovery_guard_pub: None,
            secrets: None,
        };
        Self::from_parts(header, vek)
    }

    /// Unlock an existing vault from its stored header.
    pub fn unlock(passphrase: &[u8], header_bytes: &[u8]) -> Result<Self> {
        rng::self_test()?;
        let header = VaultHeader::decode(header_bytes)?; // enforces the KDF floor
        // A passphrase that fails the creation policy cannot be the right one;
        // report it as wrong rather than revealing which rule it failed.
        let pass = kdf::normalize_passphrase(passphrase).map_err(|_| VaultError::WrongPassphrase)?;

        let mk = kdf::master_key(&pass, &header.salt, &header.kdf)?;
        let kek = kdf::subkey(&mk, &header.vault_id, labels::KEK, header.key_generation)?;
        drop(mk);

        // AAD binds vault_id, key_generation and every KDF parameter. A header with
        // any of them altered fails here exactly as a wrong passphrase does.
        let aad = aad::wrapped_vek(&header.vault_id, header.key_generation, &header.kdf);
        let vek_bytes = aead::open(kek.expose(), &header.wrapped_vek_nonce, &aad, &header.wrapped_vek)
            .map_err(|_| VaultError::WrongPassphrase)?;
        let vek = SecretKey::from_slice(&vek_bytes)?;
        Self::from_parts(header, vek)
    }

    // ------------------------------------------------- resume after a refresh

    /// Seal the VEK under a random key held by one browser tab (owner decision
    /// 2026-10-13: the website stays open across a refresh and locks when the tab
    /// closes). The caller keeps `tab_key` only in that tab's own storage and the
    /// blob beside the vault; either alone opens nothing.
    ///
    /// What this concedes, stated plainly: while the tab is open, code running in
    /// that page could read both halves — the same exposure as the open vault in
    /// that page already has. It never outlives the tab: closing it drops the key.
    ///
    /// Format: `0x01 || nonce(24) || ciphertext`.
    pub fn seal_resume(&self, tab_key: &[u8]) -> Result<Vec<u8>> {
        let key: [u8; 32] = tab_key.try_into().map_err(|_| VaultError::InvalidInput("resume key must be 32 bytes"))?;
        let key = Zeroizing::new(key);
        let aad = aad::session_resume(&self.header.vault_id, self.header.key_generation);
        let (nonce, ct) = aead::seal(&key, &aad, self.vek.expose())?;
        let mut out = Vec::with_capacity(1 + nonce.len() + ct.len());
        out.push(RESUME_FORMAT);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Reopen the vault from a blob made by `seal_resume`, with that tab's key.
    /// Any mismatch — another tab's key, another vault, a vault key rotated since,
    /// an altered blob — fails exactly as a wrong passphrase does.
    pub fn resume(tab_key: &[u8], sealed: &[u8], header_bytes: &[u8]) -> Result<Self> {
        let header = VaultHeader::decode(header_bytes)?;
        let key: [u8; 32] = tab_key.try_into().map_err(|_| VaultError::WrongPassphrase)?;
        let key = Zeroizing::new(key);
        if sealed.len() < 1 + aead::NONCE_LEN + aead::TAG_LEN || sealed[0] != RESUME_FORMAT {
            return Err(VaultError::WrongPassphrase);
        }
        let mut nonce = [0u8; aead::NONCE_LEN];
        nonce.copy_from_slice(&sealed[1..1 + aead::NONCE_LEN]);
        let aad = aad::session_resume(&header.vault_id, header.key_generation);
        let vek_bytes = aead::open(&key, &nonce, &aad, &sealed[1 + aead::NONCE_LEN..]).map_err(|_| VaultError::WrongPassphrase)?;
        let vek = SecretKey::from_slice(&vek_bytes)?;
        Self::from_parts(header, vek)
    }

    // ------------------------------------------------- recovery and rotation

    /// Attach a recovery key to this vault, or replace the one it has (Part V §2, §4).
    ///
    /// Requires an unlocked vault, because it wraps the VEK — which is the whole
    /// reason this cannot be done on the user's behalf by anyone, including us.
    /// The returned key is the only copy that will ever exist; the caller shows
    /// it once and drops it.
    pub fn set_recovery_key(&mut self) -> Result<RecoveryKey> {
        let rk = RecoveryKey::generate()?;
        let blob = recovery::wrap(&rk, &self.vek, &self.header.vault_id, self.header.key_generation, &self.header.kdf)?;
        // The previous wrapping is replaced, not kept alongside. Two live
        // recovery keys would mean the old one still opens the vault, which is
        // exactly what rotating it is supposed to stop.
        self.header.recovery = Some(blob);
        // The recovery key's X25519 public half, so newly guarded items can also
        // be wrapped to it as the guardian of last resort. Items guarded under
        // the *previous* recovery key keep that wrap until they are next opened
        // and re-wrapped; `guarded_needing_new_recovery_wrap` counts them.
        self.header.recovery_guard_pub = Some(rk.guard_keys()?.1);
        Ok(rk)
    }

    pub fn has_recovery_key(&self) -> bool {
        self.header.recovery.is_some()
    }

    /// Open a vault with its recovery key instead of the passphrase (Part V §3).
    ///
    /// This deliberately does **not** return a usable session. Recovery is not a
    /// way into an unchanged vault — it is the first half of a forced re-keying.
    /// The caller must follow with [`Session::recover_finish`], which sets a new
    /// passphrase, rotates the VEK and issues a new recovery key. Splitting it in
    /// two is what makes the second half impossible to skip.
    pub fn recover_begin(words: &str, header_bytes: &[u8]) -> Result<Recovering> {
        rng::self_test()?;
        let header = VaultHeader::decode(header_bytes)?;
        let blob = header.recovery.clone().ok_or(VaultError::InvalidInput("this vault has no recovery key"))?;
        // The checksum is verified inside `from_words`, before this point, so a
        // mistyped key never reaches the unwrap and never looks like a failure.
        let rk = RecoveryKey::from_words(words)?;
        let vek = recovery::unwrap(&rk, &blob, &header.vault_id, header.key_generation, &header.kdf)
            .map_err(|_| VaultError::InvalidInput("that recovery key does not open this vault"))?;
        Ok(Recovering { header, vek, rk })
    }

    /// Finish a recovery: new passphrase, mandatory rotation, new recovery key.
    ///
    /// The rotation is not optional and there is no parameter to skip it. If the
    /// recovery key was used, it may have been used *because it was exposed*
    /// (Part V §3 step 5), and the vault that comes out of this must not be the
    /// one the old key opens.
    pub fn recover_finish(
        r: Recovering,
        new_passphrase: &[u8],
        kdf_params: KdfParams,
        now_ms: u64,
        records: &[([u8; 16], Vec<u8>)],
        file_headers: &[([u8; 16], Vec<u8>)],
    ) -> Result<(Self, Rotated)> {
        let rk = r.rk;
        let mut session = Self::from_parts(r.header, r.vek)?;

        // Everything the vault holds must be loaded before the rotation, or the
        // rotation re-encrypts an empty set and leaves the real records sealed
        // under a generation whose key has just been destroyed. That is silent,
        // total data loss, and it is why this takes the stored objects rather
        // than assuming the session already has them.
        for (id, envelope) in records {
            session.load(*id, envelope)?;
        }
        for (id, header) in file_headers {
            session.load_file_for_rotation(*id, header)?;
        }

        // Every guarded item comes back to standard tier (Part IX §5). The
        // guardians may be why the recovery key was needed; a recovered vault
        // whose guarded items still depended on them would be half recovered.
        // Each downgrade uses the recovery key's own wrap, so it needs no
        // guardian and works even when all of them are gone.
        let downgraded = session.downgrade_all_with_recovery(&rk, now_ms)?;

        let mut rotated = session.rotate(new_passphrase, kdf_params, now_ms, file_headers)?;
        rotated.downgraded = downgraded;
        Ok((session, rotated))
    }

    /// Load a document during recovery, taking its revision from the header.
    ///
    /// Recovery arrives with no local state, so the revision cannot come from
    /// anywhere else. The value is bound into the AAD, so a header claiming the
    /// wrong one fails to open rather than opening as something else.
    fn load_file_for_rotation(&mut self, file_id: [u8; 16], header: &[u8]) -> Result<()> {
        let revision = file::header_revision(header)?;
        self.load_file(file_id, header, revision)
    }

    /// Change the master passphrase (Part V §4, Part II §8).
    ///
    /// Re-wraps the VEK under a key derived from the new passphrase with a fresh
    /// salt. Nothing else changes: the VEK is unchanged, so no record is touched
    /// and no other device has to do anything. This is the cheap operation, and
    /// it is cheap precisely because the VEK was never derived from the
    /// passphrase in the first place.
    pub fn change_passphrase(&mut self, new_passphrase: &[u8], kdf_params: KdfParams) -> Result<()> {
        kdf_params.validate()?;
        let pass = kdf::normalize_passphrase(new_passphrase)?;
        let salt: [u8; kdf::SALT_LEN] = rng::array()?;

        let mk = kdf::master_key(&pass, &salt, &kdf_params)?;
        let kek = kdf::subkey(&mk, &self.header.vault_id, labels::KEK, self.header.key_generation)?;
        drop(mk);

        let aad = aad::wrapped_vek(&self.header.vault_id, self.header.key_generation, &kdf_params);
        let (nonce, ct) = aead::seal(kek.expose(), &aad, self.vek.expose())?;
        let wrapped: [u8; WRAPPED_VEK_LEN] =
            ct.try_into().map_err(|_| VaultError::Malformed("wrapped key length"))?;

        // Committed only once every step above has succeeded. A half-applied
        // passphrase change is a locked-out user.
        self.header.kdf = kdf_params;
        self.header.salt = salt;
        self.header.wrapped_vek_nonce = nonce;
        self.header.wrapped_vek = wrapped;

        // The recovery wrapping binds the KDF parameters, so it has to be
        // re-made under the new ones. That invalidates the old recovery key,
        // which the caller MUST surface — silently retiring someone's recovery
        // key would be the worst kind of helpful.
        if self.header.recovery.is_some() {
            self.header.recovery = None;
            self.header.recovery_guard_pub = None;
        }
        Ok(())
    }

    /// Rotate the vault encryption key (Part II §8).
    ///
    /// A new VEK, a new key generation, and every record re-encrypted under the
    /// subkeys that follow from them. Documents are *not* re-encrypted: each one
    /// has its own content key, and only that key's wrapping moves — which is
    /// why per-file keys exist and why rotating a vault full of large documents
    /// costs about as much as rotating an empty one.
    ///
    /// Returns everything the caller must persist. Nothing is written here, and
    /// the session is left holding the new keys, so a caller that fails to store
    /// the result has a vault whose header and records disagree — which is why
    /// the caller is expected to write the header **last**, after every record.
    ///
    /// **The caller must have loaded every record it holds before calling this.**
    /// Only what the session holds is re-encrypted; anything still sitting in
    /// storage unloaded would be left sealed under a generation whose key is
    /// about to be destroyed. `Rotated::records` reports what was re-encrypted
    /// precisely so a caller can check that number against its own.
    pub fn rotate(
        &mut self,
        passphrase: &[u8],
        kdf_params: KdfParams,
        now_ms: u64,
        file_headers: &[([u8; 16], Vec<u8>)],
    ) -> Result<Rotated> {
        kdf_params.validate()?;
        let pass = kdf::normalize_passphrase(passphrase)?;
        let generation = self
            .header
            .key_generation
            .checked_add(1)
            .ok_or(VaultError::InvalidInput("key generation exhausted"))?;

        let vault_id = self.header.vault_id;
        let vek = SecretKey::random()?;
        let record_key = kdf::subkey(&vek, &vault_id, labels::RECORD, generation)?;
        let file_kek = kdf::subkey(&vek, &vault_id, labels::FILE_KEK, generation)?;

        // Re-encrypt every record under the new generation. The revision is
        // carried forward unchanged: a rotation is not an edit, and bumping
        // revisions would make every other device think the content changed.
        let mut records = Vec::with_capacity(self.records.len());
        for (id, entry) in &self.records {
            let envelope = record::seal(record_key.expose(), &vault_id, id, entry.revision, generation, &entry.record)?;
            records.push(Rekeyed { id: *id, revision: entry.revision, envelope });
        }

        // Documents: rewrap each content key under the new FileKEK. The chunk
        // bodies are untouched, so a 2 GB document costs one 48-byte rewrap.
        let mut files = Vec::with_capacity(self.files.len());
        for (id, entry) in &self.files {
            let stored = file_headers
                .iter()
                .find(|(fid, _)| fid == id)
                // A document whose header the caller did not supply cannot be
                // rewrapped, and a rotation that silently left one behind would
                // destroy it. Refuse the whole rotation instead.
                .ok_or(VaultError::InvalidInput("a document's header was not supplied for rotation"))?;
            let rewrapped = file::rewrap_header(
                &self.file_kek,
                &file_kek,
                vault_id,
                *id,
                entry.revision,
                entry.key_generation,
                &stored.1,
            )?;
            files.push(Rekeyed { id: *id, revision: entry.revision, envelope: rewrapped });
        }

        // The new header, wrapped under the (possibly unchanged) passphrase.
        let salt: [u8; kdf::SALT_LEN] = rng::array()?;
        let mk = kdf::master_key(&pass, &salt, &kdf_params)?;
        let kek = kdf::subkey(&mk, &vault_id, labels::KEK, generation)?;
        drop(mk);
        let aad = aad::wrapped_vek(&vault_id, generation, &kdf_params);
        let (nonce, ct) = aead::seal(kek.expose(), &aad, vek.expose())?;
        let wrapped_vek: [u8; WRAPPED_VEK_LEN] =
            ct.try_into().map_err(|_| VaultError::Malformed("wrapped key length"))?;

        let mut header = VaultHeader {
            vault_id,
            key_generation: generation,
            kdf: kdf_params,
            salt,
            wrapped_vek_nonce: nonce,
            wrapped_vek,
            created_at: self.header.created_at,
            recovery: None,
            recovery_guard_pub: None,
            secrets: None,
        };
        // The identity key and guard key carry across the rotation, re-wrapped
        // under the new VEK. That is what keeps guardians able to verify
        // manifests, and every guarded item openable, after the vault key changes.
        header.secrets = Some(seal_secrets(&vek, &header, &self.secrets)?);

        // A rotation always issues a new recovery key, because the old one wraps
        // a VEK that no longer exists. There is no configuration in which the
        // old key survives a rotation.
        let rk = RecoveryKey::generate()?;
        header.recovery = Some(recovery::wrap(&rk, &vek, &vault_id, generation, &kdf_params)?);
        header.recovery_guard_pub = Some(rk.guard_keys()?.1);

        // Swap the session over only now that everything succeeded.
        self.record_key.wipe();
        self.file_kek.wipe();
        self.vek.wipe();
        self.header = header.clone();
        self.vek = vek;
        self.record_key = record_key;
        self.file_kek = file_kek;
        let _ = now_ms;

        Ok(Rotated { header: header.encode(), key_generation: generation, records, files, recovery_key: rk, downgraded: 0 })
    }

    fn from_parts(mut header: VaultHeader, vek: Key) -> Result<Self> {
        let record_key = kdf::subkey(&vek, &header.vault_id, labels::RECORD, header.key_generation)?;
        let file_kek = kdf::subkey(&vek, &header.vault_id, labels::FILE_KEK, header.key_generation)?;

        // A vault from before L7 has no identity key or guard key. It gets them
        // here, on its first unlock, and the caller is told to persist the header.
        // This is the whole migration: nothing else about the vault changes.
        let (secrets, header_dirty) = match &header.secrets {
            Some(blob) => (open_secrets(&vek, &header, blob)?, false),
            None => {
                let fresh = fresh_secrets()?;
                header.secrets = Some(seal_secrets(&vek, &header, &fresh)?);
                (fresh, true)
            }
        };

        Ok(Self {
            header,
            vek,
            record_key,
            file_kek,
            records: BTreeMap::new(),
            files: BTreeMap::new(),
            shared: BTreeMap::new(),
            secrets,
            header_dirty,
        })
    }

    /// True once, after something changed the header, so the caller persists it.
    pub fn take_header_dirty(&mut self) -> bool {
        core::mem::replace(&mut self.header_dirty, false)
    }

    /// Zeroize everything this session holds, in the order of Part VIII §3:
    /// decrypted records first, then the derived subkeys, then the vault key.
    pub fn wipe(&mut self) {
        for (_, entry) in core::mem::take(&mut self.records) {
            drop(entry); // Record is ZeroizeOnDrop
        }
        self.files.clear();
        self.shared.clear(); // keys and decrypted items, all ZeroizeOnDrop
        self.record_key.wipe();
        self.file_kek.wipe();
        self.secrets.gk.wipe();
        self.vek.wipe();
    }

    /// Whether this platform could pin the vault key out of swap.
    /// `Unsupported` in the browser — see [`crate::mem_lock`].
    pub fn key_lock_status(&self) -> crate::mem_lock::LockStatus {
        self.vek.lock_status()
    }

    pub fn header_bytes(&self) -> Vec<u8> {
        self.header.encode()
    }

    // ------------------------------------------------------------ L6 integrity

    /// The key new manifests are signed with: the vault identity key.
    ///
    /// Stable across rotations, and its public half is what a guardian is given
    /// at pairing — which is how a device that never holds the VEK can still
    /// verify every manifest the vault publishes.
    pub fn manifest_key(&self) -> ed25519_dalek::SigningKey {
        self.secrets.identity.clone()
    }

    /// Every key a manifest from this vault may legitimately be signed with.
    ///
    /// The identity key, and — for manifests published before L7 — the old
    /// VEK-derived key of the current generation. Accepting the second loses
    /// nothing against the adversary this protects against: both need the VEK,
    /// which a server never has. It is what lets a vault's first L7 sync verify
    /// the L6 manifest already on the server instead of reporting it as forged.
    pub fn manifest_verifiers(&self) -> Result<Vec<ed25519_dalek::VerifyingKey>> {
        let legacy = crate::manifest::manifest_key(&self.vek, &self.header.vault_id, self.header.key_generation)?;
        Ok(vec![self.secrets.identity.verifying_key(), legacy.verifying_key()])
    }

    pub fn identity_public(&self) -> [u8; 32] {
        self.secrets.identity.verifying_key().to_bytes()
    }

    /// The L6 VEK-derived device key for `device_id`. Only used to recognise this
    /// device's own pre-L7 roster entry so it can be replaced by its new key.
    pub fn legacy_device_public(&self, device_id: &[u8; 16]) -> Result<[u8; 32]> {
        Ok(crate::manifest::device_key(&self.vek, &self.header.vault_id, device_id, self.header.key_generation)?
            .verifying_key()
            .to_bytes())
    }

    /// Encrypt a device name for the roster, so the server never learns what
    /// people call their devices.
    pub fn seal_device_name(&self, name: &str) -> Result<Vec<u8>> {
        // Keyed from the guard key, not the VEK: names are read by every device
        // for as long as the roster lasts, and a VEK rotation must not turn every
        // one of them into "unknown device".
        let key = kdf::subkey(&self.secrets.gk, &self.header.vault_id, labels::DEVICE_NAMES, 1)?;
        let (nonce, ct) = aead::seal(key.expose(), &aad::device_name(&self.header.vault_id), name.as_bytes())?;
        let mut out = Vec::with_capacity(nonce.len() + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn open_device_name(&self, sealed: &[u8]) -> Result<String> {
        if sealed.len() < aead::NONCE_LEN + aead::TAG_LEN {
            return Err(VaultError::Malformed("device name"));
        }
        let key = kdf::subkey(&self.secrets.gk, &self.header.vault_id, labels::DEVICE_NAMES, 1)?;
        let mut nonce = [0u8; aead::NONCE_LEN];
        nonce.copy_from_slice(&sealed[..aead::NONCE_LEN]);
        let plain = aead::open(key.expose(), &nonce, &aad::device_name(&self.header.vault_id), &sealed[aead::NONCE_LEN..])?;
        String::from_utf8(plain.to_vec()).map_err(|_| VaultError::Malformed("device name"))
    }

    /// Seal a small per-device setting under the guard key, bound to `label`.
    ///
    /// Used for how this device confirms it is you: a passkey's public key and
    /// an authenticator-app secret. Sealed so a copy of the browser's storage
    /// reveals neither, and so neither can be swapped for an attacker's own —
    /// a forged blob fails to open rather than being trusted.
    pub fn seal_local_setting(&self, label: &str, value: &[u8]) -> Result<Vec<u8>> {
        if label.is_empty() || label.len() > 64 || value.len() > 4096 {
            return Err(VaultError::InvalidInput("local setting size"));
        }
        let key = kdf::subkey(&self.secrets.gk, &self.header.vault_id, labels::LOCAL_SETTINGS, 1)?;
        let (nonce, ct) = aead::seal(key.expose(), &aad::local_setting(&self.header.vault_id, label), value)?;
        let mut out = Vec::with_capacity(nonce.len() + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn open_local_setting(&self, label: &str, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if sealed.len() < aead::NONCE_LEN + aead::TAG_LEN {
            return Err(VaultError::Malformed("local setting"));
        }
        let key = kdf::subkey(&self.secrets.gk, &self.header.vault_id, labels::LOCAL_SETTINGS, 1)?;
        let mut nonce = [0u8; aead::NONCE_LEN];
        nonce.copy_from_slice(&sealed[..aead::NONCE_LEN]);
        let plain = aead::open(key.expose(), &nonce, &aad::local_setting(&self.header.vault_id, label), &sealed[aead::NONCE_LEN..])?;
        Ok(Zeroizing::new(plain.to_vec()))
    }

    // --------------------------------------------------------- guarded items

    /// Move an item's password and notes into a guarded blob (Part IX §3).
    ///
    /// After this, the plaintext of those two fields exists nowhere in the vault:
    /// not in the record, not in memory beyond this call. Opening it again takes
    /// a guardian.
    pub fn guard(&mut self, id: &[u8; 16], policy: Policy<'_>, now_ms: u64) -> Result<Saved> {
        let e = self.records.get(id).ok_or(VaultError::NotFound)?;
        if !e.record.guarded.is_empty() {
            return Err(VaultError::InvalidInput("this item is already guarded"));
        }
        let secret = Secret {
            password: Zeroizing::new(e.record.password.clone()),
            notes: Zeroizing::new(e.record.notes.clone()),
        };
        self.store_guarded(id, &secret, policy, now_ms)
    }

    /// Re-guard an item under a fresh ephemeral key — the ratchet (Part IX §3
    /// step 7). Called straight after every reveal, so the `Z` a guardian just
    /// released opens a revision that no longer exists.
    pub fn ratchet(&mut self, id: &[u8; 16], secret: &Secret, policy: Policy<'_>, now_ms: u64) -> Result<Saved> {
        self.store_guarded(id, secret, policy, now_ms)
    }

    fn store_guarded(&mut self, id: &[u8; 16], secret: &Secret, policy: Policy<'_>, now_ms: u64) -> Result<Saved> {
        let e = self.records.get(id).ok_or(VaultError::NotFound)?;
        let revision = e.revision.checked_add(1).ok_or(VaultError::InvalidInput("revision overflow"))?;
        let blob = guarded::guard(
            &self.secrets.gk,
            &self.header.vault_id,
            id,
            revision,
            self.header.key_generation,
            secret,
            policy,
            self.header.recovery_guard_pub.as_ref(),
        )?;
        let mut rec = Record {
            title: e.record.title.clone(),
            username: e.record.username.clone(),
            password: String::new(),
            url: e.record.url.clone(),
            notes: String::new(),
            tags: e.record.tags.clone(),
            created_at: e.record.created_at,
            updated_at: now_ms,
            guarded: blob,
        };
        let envelope = record::seal(self.record_key.expose(), &self.header.vault_id, id, revision, self.header.key_generation, &rec)?;
        self.records.insert(*id, Entry { revision, record: core::mem::take(&mut rec) });
        Ok(Saved { id: *id, revision, envelope })
    }

    /// Return a guarded item to standard tier, given its opened secret.
    pub fn unguard(&mut self, id: &[u8; 16], secret: &Secret, now_ms: u64) -> Result<Saved> {
        let e = self.records.get(id).ok_or(VaultError::NotFound)?;
        let revision = e.revision.checked_add(1).ok_or(VaultError::InvalidInput("revision overflow"))?;
        let mut rec = Record {
            title: e.record.title.clone(),
            username: e.record.username.clone(),
            password: secret.password.to_string(),
            url: e.record.url.clone(),
            notes: secret.notes.to_string(),
            tags: e.record.tags.clone(),
            created_at: e.record.created_at,
            updated_at: now_ms,
            guarded: Vec::new(),
        };
        let envelope = record::seal(self.record_key.expose(), &self.header.vault_id, id, revision, self.header.key_generation, &rec)?;
        self.records.insert(*id, Entry { revision, record: core::mem::take(&mut rec) });
        Ok(Saved { id: *id, revision, envelope })
    }

    /// The parsed guarded blob of an item, or `None` if it is not guarded.
    /// Public material only: ephemeral key, wrap ids, policy.
    pub fn guarded_blob(&self, id: &[u8; 16]) -> Result<Option<guarded::Blob>> {
        let e = self.records.get(id).ok_or(VaultError::NotFound)?;
        if e.record.guarded.is_empty() {
            return Ok(None);
        }
        guarded::parse(&e.record.guarded).map(Some)
    }

    /// Open a guarded item with one guardian's `Z`.
    pub fn open_guarded(&self, id: &[u8; 16], guardian_id: &[u8; 16], z: &[u8; 32]) -> Result<Secret> {
        let blob = self.guarded_blob(id)?.ok_or(VaultError::InvalidInput("this item is not guarded"))?;
        guarded::open_single(&self.secrets.gk, &self.header.vault_id, id, &blob, guardian_id, z)
    }

    /// Open a dual-control item with both members' `Z`, in member order.
    pub fn open_guarded_dual(&self, id: &[u8; 16], z_a: &[u8; 32], z_b: &[u8; 32]) -> Result<Secret> {
        let blob = self.guarded_blob(id)?.ok_or(VaultError::InvalidInput("this item is not guarded"))?;
        guarded::open_dual(&self.secrets.gk, &self.header.vault_id, id, &blob, z_a, z_b)
    }

    /// Open every guarded item with the recovery key and return them to standard
    /// tier. Items whose recovery wrap belongs to an older recovery key cannot be
    /// opened this way and are left guarded — and counted, not hidden.
    pub fn downgrade_all_with_recovery(&mut self, rk: &RecoveryKey, now_ms: u64) -> Result<usize> {
        let (r_secret, _) = rk.guard_keys()?;
        let guarded_ids: Vec<[u8; 16]> =
            self.records.iter().filter(|(_, e)| !e.record.guarded.is_empty()).map(|(id, _)| *id).collect();
        let mut done = 0;
        for id in guarded_ids {
            let Some(blob) = self.guarded_blob(&id)? else { continue };
            let z = guarded::recovery_z(&r_secret, &blob.e_pub)?;
            if let Ok(secret) = guarded::open_single(&self.secrets.gk, &self.header.vault_id, &id, &blob, &guarded::RECOVERY_ID, &z) {
                self.unguard(&id, &secret, now_ms)?;
                done += 1;
            }
        }
        Ok(done)
    }

    /// How many guarded items are not wrapped to the *current* recovery key.
    ///
    /// These are the items a recovery could not bring back. They move to the
    /// current key the next time each one is opened and ratcheted. The number is
    /// surfaced so nobody discovers it at the worst possible moment.
    pub fn guarded_needing_new_recovery_wrap(&self) -> usize {
        let Some(current) = self.header.recovery_guard_pub else {
            return self.records.values().filter(|e| !e.record.guarded.is_empty()).count();
        };
        let _ = current;
        self.records
            .values()
            .filter(|e| !e.record.guarded.is_empty())
            .filter(|e| match guarded::parse(&e.record.guarded) {
                Ok(b) => !b.has_recovery_wrap() || b.recovery_pub.is_some_and(|p| p != current),
                Err(_) => true,
            })
            .count()
    }

    pub fn recovery_guard_public(&self) -> Option<[u8; 32]> {
        self.header.recovery_guard_pub
    }

    pub fn vault_id(&self) -> [u8; 16] {
        self.header.vault_id
    }

    pub fn key_generation(&self) -> u16 {
        self.header.key_generation
    }

    pub fn vault_id_hex(&self) -> String {
        id_to_text(&self.header.vault_id)
    }

    pub fn kdf_params(&self) -> KdfParams {
        self.header.kdf
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Decrypt a stored envelope into the session.
    ///
    /// `record_id` is the caller's storage key — the *expected* identity. An
    /// envelope stored under the wrong key fails authentication.
    pub fn load(&mut self, record_id: [u8; 16], envelope: &[u8]) -> Result<()> {
        // L1: no authoritative revision source exists yet, so the envelope's own
        // claim is used. From L6 the signed manifest supplies it (Part IV §3, V11).
        let revision = record::claimed_revision(envelope)?;
        let rec = record::open(
            self.record_key.expose(),
            &self.header.vault_id,
            &record_id,
            revision,
            self.header.key_generation,
            envelope,
        )?;
        self.records.insert(record_id, Entry { revision, record: rec });
        Ok(())
    }

    /// Create (`id = None`) or update a record. Returns the envelope to persist.
    pub fn save(&mut self, id: Option<[u8; 16]>, input: &RecordInput, now_ms: u64) -> Result<Saved> {
        let (id, revision, created_at, guarded_blob) = match id {
            Some(id) => {
                let e = self.records.get(&id).ok_or(VaultError::NotFound)?;
                let next = e.revision.checked_add(1).ok_or(VaultError::InvalidInput("revision overflow"))?;
                (id, next, e.record.created_at, e.record.guarded.clone())
            }
            None => (rng::uuid_v7(now_ms)?, 1, now_ms, Vec::new()),
        };
        // Editing a guarded item changes its title, username, URL and tags. Its
        // password and notes stay in the guarded blob, untouched — changing them
        // would need them opened, which needs a guardian. An edit that tried to
        // set them is refused rather than silently dropping the new values.
        if !guarded_blob.is_empty() && (!input.password.is_empty() || !input.notes.is_empty()) {
            return Err(VaultError::InvalidInput(
                "a guarded item's password and notes cannot be edited without opening it first",
            ));
        }
        let rec = Record {
            title: input.title.clone(),
            username: input.username.clone(),
            password: input.password.clone(),
            url: input.url.clone(),
            notes: input.notes.clone(),
            tags: input.tags.iter().map(|t| t.trim().to_owned()).filter(|t| !t.is_empty()).collect(),
            created_at,
            updated_at: now_ms,
            guarded: guarded_blob,
        };
        let envelope = record::seal(
            self.record_key.expose(),
            &self.header.vault_id,
            &id,
            revision,
            self.header.key_generation,
            &rec,
        )?;
        self.records.insert(id, Entry { revision, record: rec });
        Ok(Saved { id, revision, envelope })
    }

    pub fn remove(&mut self, id: &[u8; 16]) -> Result<()> {
        self.records.remove(id).map(|_| ()).ok_or(VaultError::NotFound)
    }

    /// Case-insensitive substring search over title, username, URL and tags.
    /// Runs inside the core; only the matching summaries leave it.
    pub fn search(&self, query: &str) -> Vec<Summary> {
        let q = query.trim().to_lowercase();
        let mut out: Vec<Summary> = self
            .records
            .iter()
            .filter(|(_, e)| {
                q.is_empty() || {
                    let r = &e.record;
                    r.title.to_lowercase().contains(&q)
                        || r.username.to_lowercase().contains(&q)
                        || r.url.to_lowercase().contains(&q)
                        || r.tags.iter().any(|t| t.to_lowercase().contains(&q))
                }
            })
            .map(|(id, e)| Summary {
                id: id_to_text(id),
                title: e.record.title.clone(),
                username: e.record.username.clone(),
                url: e.record.url.clone(),
                updated_at: e.record.updated_at,
                guarded: !e.record.guarded.is_empty(),
            })
            .collect();
        out.sort_by(|a, b| a.title.to_lowercase().cmp(&b.title.to_lowercase()).then(a.id.cmp(&b.id)));
        out
    }

    pub fn view(&self, id: &[u8; 16]) -> Result<RecordView<'_>> {
        let e = self.records.get(id).ok_or(VaultError::NotFound)?;
        let r = &e.record;
        Ok(RecordView {
            id: id_to_text(id),
            title: &r.title,
            username: &r.username,
            url: &r.url,
            notes: &r.notes,
            tags: &r.tags,
            has_password: !r.password.is_empty() || !r.guarded.is_empty(),
            revision: e.revision,
            created_at: r.created_at,
            updated_at: r.updated_at,
            guarded: !r.guarded.is_empty(),
        })
    }

    /// The one call that moves a password out of the core.
    ///
    /// Refuses a guarded item outright. Returning the empty string that sits in
    /// its plain field would look like "this item has no password", which is a
    /// lie that would send someone off to reset an account that is fine.
    pub fn reveal(&self, id: &[u8; 16]) -> Result<&str> {
        let e = self.records.get(id).ok_or(VaultError::NotFound)?;
        if !e.record.guarded.is_empty() {
            return Err(VaultError::InvalidInput("this item is guarded — a guardian must approve opening it"));
        }
        Ok(&e.record.password)
    }

    // ---------------------------------------------------------------- documents

    /// Begin encrypting a new document. Returns the writer and the id to store it under.
    pub fn begin_file(&self, now_ms: u64, true_len: u64) -> Result<([u8; 16], FileWriter)> {
        let file_id = rng::uuid_v7(now_ms)?;
        let w = FileWriter::new(
            &self.file_kek,
            self.header.vault_id,
            file_id,
            1,
            self.header.key_generation,
            true_len,
        )?;
        Ok((file_id, w))
    }

    /// Record a finished upload in the session so it appears in listings.
    pub fn register_file(&mut self, file_id: [u8; 16], finished: &FinishedFile) {
        self.files.insert(
            file_id,
            FileEntry {
                revision: 1,
                key_generation: self.header.key_generation,
                metadata: finished.metadata.clone(),
            },
        );
    }

    /// Decrypt a stored document header into the session. `file_id` is the
    /// caller's storage key — the expected identity, never the header's claim.
    pub fn load_file(&mut self, file_id: [u8; 16], header: &[u8], revision: u64) -> Result<()> {
        // The generation comes from the header rather than from the vault,
        // because a document that survived a rotation still carries the one its
        // body was sealed under. Nothing is trusted on the strength of that
        // number: it goes into the AAD, so a wrong one fails the unwrap below.
        let key_generation = file::header_generation(header)?;
        let r = file::FileReader::open(
            &self.file_kek,
            self.header.vault_id,
            file_id,
            revision,
            key_generation,
            header,
        )?;
        self.files.insert(file_id, FileEntry { revision, key_generation, metadata: r.metadata().clone() });
        Ok(())
    }

    /// Open a stored document for reading.
    pub fn open_file(&self, file_id: &[u8; 16], header: &[u8]) -> Result<file::FileReader> {
        let e = self.files.get(file_id).ok_or(VaultError::NotFound)?;
        file::FileReader::open(
            &self.file_kek,
            self.header.vault_id,
            *file_id,
            e.revision,
            e.key_generation,
            header,
        )
    }

    pub fn remove_file(&mut self, file_id: &[u8; 16]) -> Result<u32> {
        let e = self.files.remove(file_id).ok_or(VaultError::NotFound)?;
        let (_, chunks) = file::plan(e.metadata.true_byte_length)?;
        Ok(chunks)
    }

    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    pub fn search_files(&self, query: &str) -> Vec<FileSummary> {
        let q = query.trim().to_lowercase();
        let mut out: Vec<FileSummary> = self
            .files
            .iter()
            .filter(|(_, e)| q.is_empty() || e.metadata.filename.to_lowercase().contains(&q))
            .map(|(id, e)| FileSummary {
                id: id_to_text(id),
                filename: e.metadata.filename.clone(),
                mime_type: e.metadata.mime_type.clone(),
                byte_length: e.metadata.true_byte_length as f64,
                revision: e.revision,
                created_at: e.metadata.created_at,
                modified_at: e.metadata.modified_at,
            })
            .collect();
        out.sort_by(|a, b| a.filename.to_lowercase().cmp(&b.filename.to_lowercase()).then(a.id.cmp(&b.id)));
        out
    }
}

// ---------------------------------------------------------------- shared vaults
//
// docs/ORGANIZATIONS_PLAN.md, layer 2; the cryptography is in `crate::shared`.
// A shared vault's keys (one per generation) and its decrypted items live here,
// beside the personal ones, and are wiped with them. As with personal items, a
// password leaves the core only through `shared_reveal`.

pub(crate) struct SharedVault {
    keys: BTreeMap<u16, Key>,
    current: u16,
    items: BTreeMap<[u8; 16], Entry>,
}

/// A new shared vault: its id, first generation, the key sealed for its creator
/// and its sealed name — everything the server stores for it.
pub struct SharedCreated {
    pub id: [u8; 16],
    pub generation: u16,
    pub grant: Vec<u8>,
    pub name: Vec<u8>,
}

impl Session {
    fn sharing_secret(&self) -> Result<x25519_dalek::StaticSecret> {
        crate::shared::sharing_secret(&self.secrets.gk, &self.header.vault_id)
    }

    /// The public half of this person's sharing key: what others seal shared-vault keys to.
    pub fn sharing_public_key(&self) -> Result<[u8; 32]> {
        Ok(crate::shared::sharing_public(&self.sharing_secret()?))
    }

    fn shared(&self, id: &[u8; 16]) -> Result<&SharedVault> {
        self.shared.get(id).ok_or(VaultError::NotFound)
    }

    fn shared_key(&self, id: &[u8; 16], generation: u16) -> Result<&Key> {
        self.shared(id)?.keys.get(&generation).ok_or(VaultError::NotFound)
    }

    pub fn shared_create(&mut self, name: &str, now_ms: u64) -> Result<SharedCreated> {
        let id = rng::uuid_v7(now_ms)?;
        let key = crate::shared::new_key()?;
        let grant = crate::shared::grant(&self.sharing_public_key()?, &id, 1, &key)?;
        let sealed_name = crate::shared::seal_name(&key, &id, 1, name)?;
        let mut keys = BTreeMap::new();
        keys.insert(1, key);
        self.shared.insert(id, SharedVault { keys, current: 1, items: BTreeMap::new() });
        Ok(SharedCreated { id, generation: 1, grant, name: sealed_name })
    }

    /// Open a key someone granted to this person. The newest generation held is the one new items use.
    pub fn shared_load_key(&mut self, id: &[u8; 16], generation: u16, grant: &[u8]) -> Result<()> {
        let key = crate::shared::open_grant(&self.sharing_secret()?, id, generation, grant)?;
        let v = self
            .shared
            .entry(*id)
            .or_insert_with(|| SharedVault { keys: BTreeMap::new(), current: generation, items: BTreeMap::new() });
        v.keys.insert(generation, key);
        v.current = v.current.max(generation);
        Ok(())
    }

    /// Seal the current key of a shared vault for another member.
    pub fn shared_grant(&self, id: &[u8; 16], recipient_public: &[u8; 32]) -> Result<(u16, Vec<u8>)> {
        let v = self.shared(id)?;
        let key = v.keys.get(&v.current).ok_or(VaultError::NotFound)?;
        Ok((v.current, crate::shared::grant(recipient_public, id, v.current, key)?))
    }

    /// A new key generation (after someone is removed). Every item is re-sealed
    /// under it; the caller stores those and grants the new key to whoever stays.
    pub fn shared_rotate(&mut self, id: &[u8; 16]) -> Result<(u16, Vec<u8>, Vec<Saved>)> {
        let me = self.sharing_public_key()?;
        let v = self.shared.get_mut(id).ok_or(VaultError::NotFound)?;
        let generation = v.current.checked_add(1).ok_or(VaultError::InvalidInput("generation overflow"))?;
        let key = crate::shared::new_key()?;
        let mut resealed = Vec::with_capacity(v.items.len());
        for (item_id, e) in &v.items {
            let envelope = crate::shared::seal_item(&key, id, item_id, e.revision, generation, &e.record)?;
            resealed.push(Saved { id: *item_id, revision: e.revision, envelope });
        }
        let grant = crate::shared::grant(&me, id, generation, &key)?;
        v.keys.insert(generation, key);
        v.current = generation;
        Ok((generation, grant, resealed))
    }

    pub fn shared_generation(&self, id: &[u8; 16]) -> Result<u16> {
        Ok(self.shared(id)?.current)
    }

    pub fn shared_seal_name(&self, id: &[u8; 16], name: &str) -> Result<(u16, Vec<u8>)> {
        let v = self.shared(id)?;
        let key = v.keys.get(&v.current).ok_or(VaultError::NotFound)?;
        Ok((v.current, crate::shared::seal_name(key, id, v.current, name)?))
    }

    pub fn shared_open_name(&self, id: &[u8; 16], generation: u16, sealed: &[u8]) -> Result<String> {
        crate::shared::open_name(self.shared_key(id, generation)?, id, generation, sealed)
    }

    /// Admit an item pulled from the server, against the revision and generation the server listed.
    pub fn shared_load_item(
        &mut self,
        id: &[u8; 16],
        item_id: &[u8; 16],
        revision: u64,
        generation: u16,
        envelope: &[u8],
    ) -> Result<()> {
        let record = crate::shared::open_item(self.shared_key(id, generation)?, id, item_id, revision, generation, envelope)?;
        let v = self.shared.get_mut(id).ok_or(VaultError::NotFound)?;
        v.items.insert(*item_id, Entry { revision, record });
        Ok(())
    }

    pub fn shared_save(&mut self, id: &[u8; 16], item_id: Option<[u8; 16]>, input: &RecordInput, now_ms: u64) -> Result<Saved> {
        // Field limits are checked when the record is encoded (Record::encode_padded), as for personal items.
        let v = self.shared.get(id).ok_or(VaultError::NotFound)?;
        let (item_id, revision, created_at) = match item_id {
            Some(i) => {
                let e = v.items.get(&i).ok_or(VaultError::NotFound)?;
                (i, e.revision.checked_add(1).ok_or(VaultError::InvalidInput("revision overflow"))?, e.record.created_at)
            }
            None => (rng::uuid_v7(now_ms)?, 1, now_ms),
        };
        let record = Record {
            title: input.title.clone(),
            username: input.username.clone(),
            password: input.password.clone(),
            url: input.url.clone(),
            notes: input.notes.clone(),
            tags: input.tags.iter().map(|t| t.trim().to_owned()).filter(|t| !t.is_empty()).collect(),
            created_at,
            updated_at: now_ms,
            guarded: Vec::new(),
        };
        let generation = v.current;
        let key = v.keys.get(&generation).ok_or(VaultError::NotFound)?;
        let envelope = crate::shared::seal_item(key, id, &item_id, revision, generation, &record)?;
        let v = self.shared.get_mut(id).ok_or(VaultError::NotFound)?;
        v.items.insert(item_id, Entry { revision, record });
        Ok(Saved { id: item_id, revision, envelope })
    }

    /// Remove an item here; returns the revision its tombstone takes.
    pub fn shared_remove(&mut self, id: &[u8; 16], item_id: &[u8; 16]) -> Result<u64> {
        let v = self.shared.get_mut(id).ok_or(VaultError::NotFound)?;
        let e = v.items.remove(item_id).ok_or(VaultError::NotFound)?;
        e.revision.checked_add(1).ok_or(VaultError::InvalidInput("revision overflow"))
    }

    pub fn shared_search(&self, id: &[u8; 16], query: &str) -> Result<Vec<Summary>> {
        let q = query.trim().to_lowercase();
        let mut out: Vec<Summary> = self
            .shared(id)?
            .items
            .iter()
            .filter(|(_, e)| {
                q.is_empty() || {
                    let r = &e.record;
                    r.title.to_lowercase().contains(&q) || r.username.to_lowercase().contains(&q) || r.url.to_lowercase().contains(&q)
                }
            })
            .map(|(item_id, e)| Summary {
                id: id_to_text(item_id),
                title: e.record.title.clone(),
                username: e.record.username.clone(),
                url: e.record.url.clone(),
                updated_at: e.record.updated_at,
                guarded: false,
            })
            .collect();
        out.sort_by(|a, b| a.title.to_lowercase().cmp(&b.title.to_lowercase()).then(a.id.cmp(&b.id)));
        Ok(out)
    }

    pub fn shared_view(&self, id: &[u8; 16], item_id: &[u8; 16]) -> Result<RecordView<'_>> {
        let e = self.shared(id)?.items.get(item_id).ok_or(VaultError::NotFound)?;
        let r = &e.record;
        Ok(RecordView {
            id: id_to_text(item_id),
            title: &r.title,
            username: &r.username,
            url: &r.url,
            notes: &r.notes,
            tags: &r.tags,
            has_password: !r.password.is_empty(),
            revision: e.revision,
            created_at: r.created_at,
            updated_at: r.updated_at,
            guarded: false,
        })
    }

    pub fn shared_reveal(&self, id: &[u8; 16], item_id: &[u8; 16]) -> Result<&str> {
        Ok(&self.shared(id)?.items.get(item_id).ok_or(VaultError::NotFound)?.record.password)
    }

    /// Access ended (removed, or the shared vault was deleted): drop its keys and items.
    pub fn shared_forget(&mut self, id: &[u8; 16]) {
        self.shared.remove(id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASS: &[u8] = b"correct horse battery staple";
    // Tests run at the floor, never below it: there is no test-only KDF bypass.
    const P: KdfParams = KdfParams::FLOOR;

    fn input(title: &str, pw: &str) -> RecordInput {
        RecordInput {
            title: title.into(),
            username: "alice@example.test".into(),
            password: pw.into(),
            url: "https://example.test".into(),
            notes: "note".into(),
            tags: vec!["work".into()],
        }
    }

    #[test]
    fn create_then_unlock_round_trip() {
        let mut s = Session::create(PASS, P, 1_000).unwrap();
        let saved = s.save(None, &input("Bank", "hunter2"), 2_000).unwrap();
        let header = s.header_bytes();
        drop(s);

        let mut u = Session::unlock(PASS, &header).unwrap();
        u.load(saved.id, &saved.envelope).unwrap();
        assert_eq!(u.reveal(&saved.id).unwrap(), "hunter2");
        assert_eq!(u.view(&saved.id).unwrap().title, "Bank");
    }

    /// AT-37 — wrong passphrase must not unlock the VEK.
    #[test]
    fn wrong_passphrase_fails() {
        let s = Session::create(PASS, P, 1).unwrap();
        let header = s.header_bytes();
        assert_eq!(Session::unlock(b"correct horse battery stapl3", &header).err(), Some(VaultError::WrongPassphrase));
        assert_eq!(Session::unlock(b"short", &header).err(), Some(VaultError::WrongPassphrase));
    }

    /// AT-06 / AT-37 — any header field altered (but still above the floor) fails
    /// the unwrap, because every one of them is bound into the AAD.
    #[test]
    fn tampered_header_fails() {
        let s = Session::create(PASS, P, 1).unwrap();
        let good = VaultHeader::decode(&s.header_bytes()).unwrap();

        let mut h = good.clone();
        h.kdf.mem_kib += 1024; // attacker "raises" params — still must fail
        assert_eq!(Session::unlock(PASS, &h.encode()).err(), Some(VaultError::WrongPassphrase));

        let mut h = good.clone();
        h.vault_id[0] ^= 1;
        assert!(Session::unlock(PASS, &h.encode()).is_err(), "vault_id not bound");

        let mut h = good.clone();
        h.key_generation = 2;
        assert!(Session::unlock(PASS, &h.encode()).is_err(), "generation not bound");

        let mut h = good.clone();
        h.salt[0] ^= 1;
        assert!(Session::unlock(PASS, &h.encode()).is_err(), "salt not effective");

        let mut h = good;
        h.kdf.iterations = 1; // downgrade below floor
        assert_eq!(Session::unlock(PASS, &h.encode()).err(), Some(VaultError::KdfBelowFloor));
    }

    /// An envelope stored under the wrong storage key must not load.
    #[test]
    fn misfiled_envelope_rejected() {
        let mut s = Session::create(PASS, P, 1).unwrap();
        let a = s.save(None, &input("A", "a"), 2).unwrap();
        let b = s.save(None, &input("B", "b"), 3).unwrap();
        let header = s.header_bytes();
        let mut u = Session::unlock(PASS, &header).unwrap();
        assert_eq!(u.load(a.id, &b.envelope).err(), Some(VaultError::AuthenticationFailed));
    }

    #[test]
    fn envelopes_do_not_cross_vaults() {
        let mut s1 = Session::create(PASS, P, 1).unwrap();
        let saved = s1.save(None, &input("A", "a"), 2).unwrap();
        let mut s2 = Session::create(PASS, P, 1).unwrap();
        assert!(s2.load(saved.id, &saved.envelope).is_err());
    }

    #[test]
    fn update_bumps_revision_and_keeps_created_at() {
        let mut s = Session::create(PASS, P, 1).unwrap();
        let first = s.save(None, &input("A", "v1"), 10).unwrap();
        let second = s.save(Some(first.id), &input("A", "v2"), 20).unwrap();
        assert_eq!(first.revision, 1);
        assert_eq!(second.revision, 2);
        let v = s.view(&first.id).unwrap();
        assert_eq!((v.created_at, v.updated_at, v.revision), (10, 20, 2));
        assert_eq!(s.reveal(&first.id).unwrap(), "v2");
        assert_eq!(s.save(Some([9; 16]), &input("x", "y"), 1).err().map(|e| e.to_string()), Some("record not found".into()));
    }

    #[test]
    fn search_and_remove() {
        let mut s = Session::create(PASS, P, 1).unwrap();
        s.save(None, &input("GitHub", "a"), 1).unwrap();
        let bank = s.save(None, &input("Bank of Example", "b"), 2).unwrap();
        assert_eq!(s.search("").len(), 2);
        assert_eq!(s.search("bank").len(), 1);
        assert_eq!(s.search("WORK").len(), 2, "tag search is case-insensitive");
        assert_eq!(s.search("nothing").len(), 0);
        s.remove(&bank.id).unwrap();
        assert_eq!(s.len(), 1);
        assert!(s.remove(&bank.id).is_err());
    }

    /// L1 exit gate: "the vault file survives a canary sweep". Seed distinctive
    /// markers into every field, then search everything that would be persisted —
    /// raw, hex, base64 and UTF-16 — for any trace of them.
    #[test]
    fn canary_sweep_of_persisted_bytes() {
        let canaries = [
            "CANARY-TITLE-7f3a9c",
            "CANARY-USER-2b8e41",
            "CANARY-PASS-d19f07",
            "CANARY-URL-5c6e2a",
            "CANARY-NOTE-a04b88",
            "CANARY-TAG-e7710d",
        ];
        let pass = "CANARY-MASTER-PASSPHRASE-91c2";
        let mut s = Session::create(pass.as_bytes(), P, 1).unwrap();
        let saved = s
            .save(
                None,
                &RecordInput {
                    title: canaries[0].into(),
                    username: canaries[1].into(),
                    password: canaries[2].into(),
                    url: canaries[3].into(),
                    notes: canaries[4].into(),
                    tags: vec![canaries[5].into()],
                },
                2,
            )
            .unwrap();

        let mut persisted = s.header_bytes();
        persisted.extend_from_slice(&saved.envelope);

        for c in canaries.iter().copied().chain([pass]) {
            for needle in encodings(c) {
                assert!(
                    !persisted.windows(needle.len()).any(|w| w == needle.as_slice()),
                    "canary {c} found in persisted bytes"
                );
            }
        }
    }

    fn encodings(s: &str) -> Vec<Vec<u8>> {
        let raw = s.as_bytes().to_vec();
        let hex: Vec<u8> = raw.iter().flat_map(|b| format!("{b:02x}").into_bytes()).collect();
        let utf16: Vec<u8> = s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        // Base64 at all three alignments, trimmed to the stable interior.
        let b64: Vec<Vec<u8>> = (0..3)
            .map(|pad| {
                let mut v = vec![b'x'; pad];
                v.extend_from_slice(&raw);
                let enc = base64(&v);
                enc[4..enc.len() - 4].to_vec()
            })
            .collect();
        let mut out = vec![raw, hex, utf16];
        out.extend(b64);
        out
    }

    fn base64(data: &[u8]) -> Vec<u8> {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = Vec::new();
        for c in data.chunks(3) {
            let n = (u32::from(c[0]) << 16)
                | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
                | u32::from(*c.get(2).unwrap_or(&0));
            for i in 0..=c.len() {
                out.push(T[((n >> (18 - 6 * i)) & 63) as usize]);
            }
        }
        out
    }
}
