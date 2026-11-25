#![forbid(unsafe_code)]
//! Associated-data construction (Part II §4).
//!
//! Every AEAD operation binds AAD. The encoding is fixed-width binary — no JSON,
//! no text, no variable-length fields — so two different contexts can never
//! produce the same byte string.
//!
//! **Callers must build AAD from the context they expect**, never from fields that
//! arrived alongside the ciphertext. That is what turns ciphertext substitution and
//! revision rollback into authentication failures.

use crate::kdf::KdfParams;

pub const MAGIC: [u8; 4] = *b"SNSV";
pub const FORMAT_VERSION: u16 = 1;

/// Context tags. Values are permanently reserved; reuse is a format break.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ContextTag {
    Record = 0x01,
    WrappedVek = 0x02,
    FileChunk = 0x03,
    FileHeader = 0x04,
    Manifest = 0x05,
    Backup = 0x06,
    WrappedVekRecovery = 0x07,
    IndexShard = 0x08,
    WrappedFck = 0x09,
    Metadata = 0x0A,
    GuardedItemKey = 0x0B,
    /// The vault's own secrets — its identity signing key and guard key —
    /// wrapped under a VEK subkey in the header (L7).
    VaultSecrets = 0x0C,
    /// A device or guardian name in the roster, sealed under a guard-key subkey
    /// so it survives rotation.
    DeviceName = 0x0D,
    /// A per-device setting kept beside the vault — how this device confirms
    /// it is you (a passkey's public key, an authenticator secret). Bound to its
    /// label so one setting can never be presented as another.
    LocalSetting = 0x0E,
    /// The VEK sealed under a random key held by one browser tab, so that tab can
    /// reopen the vault after a refresh without the passphrase (owner decision
    /// 2026-10-13). Bound to the vault and its key generation.
    SessionResume = 0x0F,
    SharedItem = 0x10,
    SharedName = 0x11,
}

impl ContextTag {
    pub const ALL: [ContextTag; 17] = [
        Self::Record,
        Self::WrappedVek,
        Self::FileChunk,
        Self::FileHeader,
        Self::Manifest,
        Self::Backup,
        Self::WrappedVekRecovery,
        Self::IndexShard,
        Self::WrappedFck,
        Self::Metadata,
        Self::GuardedItemKey,
        Self::VaultSecrets,
        Self::DeviceName,
        Self::LocalSetting,
        Self::SessionResume,
        Self::SharedItem,
        Self::SharedName,
    ];

    /// Fixed width of `context_extra` for this tag.
    pub const fn extra_len(self) -> usize {
        match self {
            // Both wrappings of the VEK bind the KDF parameters, so that a store
            // cannot downgrade them on either path.
            // Every context that binds KDF parameters uses the same 10-byte shape.
            Self::WrappedVek | Self::WrappedVekRecovery | Self::Backup => 10,
            Self::FileChunk => 5,       // u32 chunk_index, u8 is_final
            Self::GuardedItemKey => 16, // guardian_key_id
            _ => 0,
        }
    }
}

/// Length of the fixed prefix shared by every AAD.
pub const BASE_LEN: usize = 4 + 2 + 1 + 16 + 16 + 8 + 2;

fn build(
    tag: ContextTag,
    vault_id: &[u8; 16],
    object_id: &[u8; 16],
    revision: u64,
    key_generation: u16,
    extra: &[u8],
) -> Vec<u8> {
    // Width is enforced by the typed constructors below; this is a belt-and-braces check.
    debug_assert_eq!(extra.len(), tag.extra_len());
    let mut out = Vec::with_capacity(BASE_LEN + extra.len());
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
    out.push(tag as u8);
    out.extend_from_slice(vault_id);
    out.extend_from_slice(object_id);
    out.extend_from_slice(&revision.to_be_bytes());
    out.extend_from_slice(&key_generation.to_be_bytes());
    out.extend_from_slice(extra);
    out
}

/// `0x01` — a vault record payload.
pub fn record(vault_id: &[u8; 16], record_id: &[u8; 16], revision: u64, key_generation: u16) -> Vec<u8> {
    build(ContextTag::Record, vault_id, record_id, revision, key_generation, &[])
}

/// `0x02` — the VEK wrapped under the passphrase-derived KEK.
///
/// KDF parameters are bound here so that a malicious store cannot downgrade them:
/// altering any parameter changes the AAD and the unwrap fails.
pub fn wrapped_vek(vault_id: &[u8; 16], key_generation: u16, kdf: &KdfParams) -> Vec<u8> {
    let mut extra = [0u8; 10];
    extra[0..4].copy_from_slice(&kdf.mem_kib.to_be_bytes());
    extra[4..8].copy_from_slice(&kdf.iterations.to_be_bytes());
    extra[8] = kdf.parallelism;
    extra[9] = crate::kdf::KDF_ALG_ARGON2ID;
    build(ContextTag::WrappedVek, vault_id, vault_id, u64::from(key_generation), key_generation, &extra)
}

/// `0x06` — an `sns-backup/1` container.
///
/// `context_extra` carries the KDF parameters the container is sealed under, so
/// a stored backup cannot have them weakened to make its passphrase cheaper to
/// guess. The caller appends the rest of the public preamble.
pub fn backup(
    vault_id: &[u8; 16],
    backup_id: &[u8; 16],
    revision: u64,
    key_generation: u16,
    extra: &[u8; 10],
) -> Vec<u8> {
    build(ContextTag::Backup, vault_id, backup_id, revision, key_generation, extra)
}

/// `0x0B` — a guarded item's key, wrapped for one guardian (Part IX §10).
///
/// `context_extra` is the guardian id, so a wrap made for one guardian cannot be
/// presented as another's.
pub fn guarded_item_key(
    vault_id: &[u8; 16],
    item_id: &[u8; 16],
    revision: u64,
    key_generation: u16,
    guardian_id: &[u8; 16],
) -> Vec<u8> {
    build(ContextTag::GuardedItemKey, vault_id, item_id, revision, key_generation, guardian_id)
}

/// `0x0C` — the vault's identity key and guard key, wrapped under the VEK.
pub fn vault_secrets(vault_id: &[u8; 16], key_generation: u16) -> Vec<u8> {
    build(ContextTag::VaultSecrets, vault_id, vault_id, u64::from(key_generation), key_generation, &[])
}

/// `0x0D` — a roster name. One key seals every name in a vault, so the AAD binds
/// only the vault: a name is not a secret, only kept from the server.
pub fn device_name(vault_id: &[u8; 16]) -> Vec<u8> {
    build(ContextTag::DeviceName, vault_id, vault_id, 0, 0, &[])
}

/// `0x0E` — a local setting. `object_id` is the first 16 bytes of BLAKE3 over
/// the setting's label, so a sealed value opens only under the label it was
/// written for.
pub fn local_setting(vault_id: &[u8; 16], label: &str) -> Vec<u8> {
    let digest = blake3::hash(label.as_bytes());
    let mut object_id = [0u8; 16];
    object_id.copy_from_slice(&digest.as_bytes()[..16]);
    build(ContextTag::LocalSetting, vault_id, &object_id, 0, 0, &[])
}

/// `0x0F` — the VEK sealed under one browser tab's resume key. A different tag
/// from both other VEK wrappings, so a resume blob can never be presented as a
/// passphrase or recovery wrapping, and the key generation is bound so a blob
/// from before a rotation does not open the rotated vault.
pub fn session_resume(vault_id: &[u8; 16], key_generation: u16) -> Vec<u8> {
    build(ContextTag::SessionResume, vault_id, vault_id, u64::from(key_generation), key_generation, &[])
}

/// `0x10` — an item in a shared vault (docs/ORGANIZATIONS_PLAN.md, layer 2).
///
/// The same shape as a personal record, with the shared vault's id where the
/// vault id goes and its own tag: a shared item can never be presented as a
/// personal record, or the other way round, even under a key that opens both.
pub fn shared_item(shared_id: &[u8; 16], item_id: &[u8; 16], revision: u64, key_generation: u16) -> Vec<u8> {
    build(ContextTag::SharedItem, shared_id, item_id, revision, key_generation, &[])
}

/// `0x11` — a shared vault's name, sealed under its key. Bound to the shared
/// vault and the key generation, so a name cannot be moved to another one.
pub fn shared_name(shared_id: &[u8; 16], key_generation: u16) -> Vec<u8> {
    build(ContextTag::SharedName, shared_id, shared_id, 0, key_generation, &[])
}

/// `0x07` — the VEK wrapped under a recovery key.
///
/// Same shape as `wrapped_vek` and deliberately a different tag: a blob wrapped
/// for recovery must never open as one wrapped under the passphrase, or the two
/// paths would be one path with two names.
pub fn wrapped_vek_recovery(vault_id: &[u8; 16], key_generation: u16, kdf: &KdfParams) -> Vec<u8> {
    let mut extra = [0u8; 10];
    extra[0..4].copy_from_slice(&kdf.mem_kib.to_be_bytes());
    extra[4..8].copy_from_slice(&kdf.iterations.to_be_bytes());
    extra[8] = kdf.parallelism;
    extra[9] = crate::kdf::KDF_ALG_ARGON2ID;
    build(ContextTag::WrappedVekRecovery, vault_id, vault_id, u64::from(key_generation), key_generation, &extra)
}

/// `0x03` — one chunk of a document body.
///
/// `chunk_index` and `is_final` are bound here *and* carried in the nonce, which
/// is what turns truncation and reordering into authentication failures rather
/// than silent short reads (Part II §6).
pub fn file_chunk(
    vault_id: &[u8; 16],
    file_id: &[u8; 16],
    revision: u64,
    key_generation: u16,
    chunk_index: u32,
    is_final: bool,
) -> Vec<u8> {
    let mut extra = [0u8; 5];
    extra[0..4].copy_from_slice(&chunk_index.to_be_bytes());
    extra[4] = u8::from(is_final);
    build(ContextTag::FileChunk, vault_id, file_id, revision, key_generation, &extra)
}

/// `0x04` — a document's header and its encrypted metadata.
pub fn file_header(vault_id: &[u8; 16], file_id: &[u8; 16], revision: u64, key_generation: u16) -> Vec<u8> {
    build(ContextTag::FileHeader, vault_id, file_id, revision, key_generation, &[])
}

/// `0x09` — a per-file content key wrapped under the FileKEK.
pub fn wrapped_fck(vault_id: &[u8; 16], file_id: &[u8; 16], key_generation: u16) -> Vec<u8> {
    build(
        ContextTag::WrappedFck,
        vault_id,
        file_id,
        u64::from(key_generation),
        key_generation,
        &[],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const V: [u8; 16] = [0x11; 16];
    const R: [u8; 16] = [0x22; 16];

    #[test]
    fn tags_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for t in ContextTag::ALL {
            assert!(seen.insert(t as u8), "duplicate tag {:#x}", t as u8);
        }
    }

    #[test]
    fn every_tag_builds_at_its_fixed_width() {
        for t in ContextTag::ALL {
            let extra = vec![0u8; t.extra_len()];
            let a = build(t, &V, &R, 1, 1, &extra);
            assert_eq!(a.len(), BASE_LEN + t.extra_len());
            assert_eq!(a[6], t as u8);
        }
    }

    #[test]
    fn record_layout_is_exact() {
        let a = record(&V, &R, 0x0102_0304_0506_0708, 0x0a0b);
        let mut expect = Vec::new();
        expect.extend_from_slice(b"SNSV");
        expect.extend_from_slice(&[0x00, 0x01]);
        expect.push(0x01);
        expect.extend_from_slice(&V);
        expect.extend_from_slice(&R);
        expect.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        expect.extend_from_slice(&[0x0a, 0x0b]);
        assert_eq!(a, expect);
    }

    #[test]
    fn every_bound_field_changes_the_aad() {
        let base = record(&V, &R, 5, 1);
        assert_ne!(base, record(&[0x12; 16], &R, 5, 1), "vault_id not bound");
        assert_ne!(base, record(&V, &[0x23; 16], 5, 1), "record_id not bound");
        assert_ne!(base, record(&V, &R, 6, 1), "revision not bound");
        assert_ne!(base, record(&V, &R, 5, 2), "key_generation not bound");
    }

    #[test]
    fn chunk_index_and_final_flag_are_bound() {
        let base = file_chunk(&V, &R, 1, 1, 7, false);
        assert_ne!(base, file_chunk(&V, &R, 1, 1, 8, false), "chunk index not bound");
        assert_ne!(base, file_chunk(&V, &R, 1, 1, 7, true), "final flag not bound");
        assert_ne!(base, file_chunk(&V, &R, 2, 1, 7, false), "revision not bound");
        assert_eq!(base.len(), BASE_LEN + 5);
    }

    #[test]
    fn file_contexts_are_distinct() {
        let chunk = file_chunk(&V, &R, 1, 1, 0, true);
        let header = file_header(&V, &R, 1, 1);
        let fck = wrapped_fck(&V, &R, 1);
        assert_ne!(chunk[6], header[6]);
        assert_ne!(header[6], fck[6]);
        assert_ne!(chunk[6], fck[6]);
    }

    #[test]
    fn kdf_params_are_bound_into_wrapped_vek_aad() {
        let p = crate::kdf::KdfParams::FLOOR;
        let base = wrapped_vek(&V, 1, &p);
        let mut q = p;
        q.mem_kib += 1;
        assert_ne!(base, wrapped_vek(&V, 1, &q));
        let mut q = p;
        q.iterations += 1;
        assert_ne!(base, wrapped_vek(&V, 1, &q));
        let mut q = p;
        q.parallelism += 1;
        assert_ne!(base, wrapped_vek(&V, 1, &q));
    }
}
