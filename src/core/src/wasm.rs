// wasm-bindgen's macros expand to `unsafe` FFI glue. This module contains no
// hand-written unsafe code; the allowance exists only for that generated glue.
#![allow(unsafe_code)]
//! The browser boundary.
//!
//! This is the web equivalent of the spec's "narrow typed IPC" (Part VIII §1).
//! It runs inside a dedicated Web Worker, so the page's main thread never shares
//! a heap with the keys. Exposed: verbs. Not exposed: any key, any whole-vault
//! dump, any envelope decryption other than into the session.

use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

use crate::file::{FileReader, FileWriter, FinishedFile};
use crate::identity::{AccountIdentity, Purpose};
use crate::manifest::{self, Attestation, DeviceEntry, Head, Leaf, Manifest, ObjectKind};
use crate::backup::{self, BackedFile, BackedRecord, Contents};
use crate::device::DeviceKeys;
use crate::guarded::{Guardian, Policy, Secret};
use crate::session::{Recovering, Rotated};
use zeroize::Zeroizing;
use crate::generator::{self, GenOptions};
use crate::kdf::KdfParams;
use crate::record::{id_from_text, id_to_text, RecordInput};
use crate::session::Session;
use crate::VaultError;

fn js_err(e: VaultError) -> JsError {
    // VaultError messages are &'static str by construction: nothing secret can leak here.
    JsError::new(&e.to_string())
}

fn ms(now_ms: f64) -> u64 {
    if now_ms.is_finite() && now_ms > 0.0 {
        now_ms as u64
    } else {
        0
    }
}

#[wasm_bindgen]
pub struct VaultHandle {
    inner: Session,
}

/// Why the vault locked. Surfaced to the user so an unexpected lock is visible
/// rather than mysterious.
#[wasm_bindgen]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockReason {
    Manual = 0,
    Idle = 1,
    Hidden = 2,
    Shutdown = 3,
}

#[wasm_bindgen(getter_with_clone)]
#[derive(Clone)]
pub struct SaveResult {
    pub id: String,
    pub revision: f64,
    pub envelope: Vec<u8>,
}

/// A new shared vault, as the server stores it.
#[wasm_bindgen(getter_with_clone)]
#[derive(Clone)]
pub struct SharedCreatedResult {
    pub id: String,
    pub generation: u16,
    pub grant: Vec<u8>,
    pub name: Vec<u8>,
}

/// A shared vault's new key generation: this person's grant and every item re-sealed.
#[wasm_bindgen(getter_with_clone)]
#[derive(Clone)]
pub struct SharedRotated {
    pub generation: u16,
    pub grant: Vec<u8>,
    pub items: Vec<SaveResult>,
}

#[wasm_bindgen]
impl VaultHandle {
    /// Create a vault. `passphrase` is UTF-8 bytes; it is zeroized before return,
    /// and wasm-bindgen copies the zeroed buffer back over the caller's array.
    pub fn create(passphrase: &mut [u8], profile: &str, now_ms: f64) -> Result<VaultHandle, JsError> {
        let kdf = match profile {
            "desktop" => KdfParams::DESKTOP_2026,
            "mobile" => KdfParams::MOBILE_2026,
            _ => {
                passphrase.zeroize();
                return Err(js_err(VaultError::InvalidInput("unknown KDF profile")));
            }
        };
        let r = Session::create(passphrase, kdf, ms(now_ms));
        passphrase.zeroize();
        r.map(|inner| VaultHandle { inner }).map_err(js_err)
    }

    /// Unlock from a stored header. `passphrase` is zeroized before return.
    pub fn unlock(passphrase: &mut [u8], header: &[u8]) -> Result<VaultHandle, JsError> {
        let r = Session::unlock(passphrase, header);
        passphrase.zeroize();
        r.map(|inner| VaultHandle { inner }).map_err(js_err)
    }

    /// Reopen after a page refresh from this tab's resume blob (`Session::resume`).
    pub fn resume(tab_key: &mut [u8], sealed: &[u8], header: &[u8]) -> Result<VaultHandle, JsError> {
        let r = Session::resume(tab_key, sealed, header);
        tab_key.zeroize();
        r.map(|inner| VaultHandle { inner }).map_err(js_err)
    }

    /// Seal the vault key for one tab's resume (`Session::seal_resume`). The tab key is zeroized.
    #[wasm_bindgen(js_name = sealResume)]
    pub fn seal_resume(&self, tab_key: &mut [u8]) -> Result<Vec<u8>, JsError> {
        let r = self.inner.seal_resume(tab_key);
        tab_key.zeroize();
        r.map_err(js_err)
    }

    pub fn header(&self) -> Vec<u8> {
        self.inner.header_bytes()
    }

    #[wasm_bindgen(js_name = vaultId)]
    pub fn vault_id(&self) -> String {
        self.inner.vault_id_hex()
    }

    #[wasm_bindgen(js_name = kdfMemoryMib)]
    pub fn kdf_memory_mib(&self) -> u32 {
        self.inner.kdf_params().mem_kib / 1024
    }

    pub fn count(&self) -> usize {
        self.inner.len()
    }

    /// Whether the vault key could be pinned out of swap. Always `false` in the
    /// browser: WebAssembly has no page-locking primitive (Part VIII §9).
    #[wasm_bindgen(js_name = keyPagesLocked)]
    pub fn key_pages_locked(&self) -> bool {
        self.inner.key_lock_status() == crate::mem_lock::LockStatus::Locked
    }

    // ---------------------------------------------------------- L6 integrity

    /// This device's pre-L7 (VEK-derived) key, so its old roster entry can be
    /// recognised and replaced by its new independent key.
    #[wasm_bindgen(js_name = legacyDevicePublic)]
    pub fn legacy_device_public(&self, device_id: &str) -> Result<String, JsError> {
        let id = crate::record::id_from_text(device_id).map_err(js_err)?;
        Ok(to_hex(&self.inner.legacy_device_public(&id).map_err(js_err)?))
    }

    /// The vault identity key's public half — what a guardian is given at
    /// pairing, and what it verifies every manifest against.
    #[wasm_bindgen(js_name = identityPublic)]
    pub fn identity_public(&self) -> String {
        to_hex(&self.inner.identity_public())
    }

    /// True once after something changed the header (the L7 migration, for one),
    /// so the caller knows to persist it.
    #[wasm_bindgen(js_name = takeHeaderDirty)]
    pub fn take_header_dirty(&mut self) -> bool {
        self.inner.take_header_dirty()
    }

    #[wasm_bindgen(js_name = sealDeviceName)]
    pub fn seal_device_name(&self, name: &str) -> Result<String, JsError> {
        if name.len() > 120 {
            return Err(js_err(VaultError::InvalidInput("device name too long")));
        }
        Ok(to_hex(&self.inner.seal_device_name(name).map_err(js_err)?))
    }

    /// Seal a per-device setting (see `Session::seal_local_setting`). Hex out.
    #[wasm_bindgen(js_name = sealLocalSetting)]
    pub fn seal_local_setting(&self, label: &str, value: &[u8]) -> Result<String, JsError> {
        Ok(to_hex(&self.inner.seal_local_setting(label, value).map_err(js_err)?))
    }

    /// Open a per-device setting. Fails — never returns garbage — if the blob
    /// was written for another label, another vault, or was altered.
    #[wasm_bindgen(js_name = openLocalSetting)]
    pub fn open_local_setting(&self, label: &str, sealed_hex: &str) -> Result<Vec<u8>, JsError> {
        let sealed = hex_to_vec(sealed_hex)?;
        Ok(self.inner.open_local_setting(label, &sealed).map_err(js_err)?.to_vec())
    }

    #[wasm_bindgen(js_name = openDeviceName)]
    pub fn open_device_name(&self, sealed_hex: &str) -> String {
        // A name that will not open is shown as unnamed, not as an error: it is
        // a label, and failing to read a label must not break the device list.
        hex_to_vec(sealed_hex)
            .ok()
            .and_then(|b| self.inner.open_device_name(&b).ok())
            .unwrap_or_default()
    }

    /// Sign a manifest over the leaf set the caller supplies (Part IV §2).
    ///
    /// The caller supplies the leaves because only it holds the stored ciphertext
    /// envelopes the content hashes are taken over. It does not get to choose the
    /// root: the root is computed here, from those leaves. It is signed with the
    /// vault identity key.
    #[wasm_bindgen(js_name = publishManifest)]
    pub fn publish_manifest(
        &self,
        author_device: &str,
        counter: f64,
        prev_hash: &str,
        created_at: f64,
        leaves: JsValue,
        devices: JsValue,
    ) -> Result<Vec<u8>, JsError> {
        let leaves = leaves_from(leaves)?;
        let devices = roster_from(devices)?;
        let m = Manifest {
            format_version: manifest::MANIFEST_FORMAT_VERSION,
            vault_id: self.inner.vault_id(),
            manifest_counter: counter as u64,
            key_generation: self.inner.key_generation(),
            created_at: ms(created_at),
            author_device: hex_to_32(author_device)?,
            merkle_root: manifest::merkle_root(&leaves),
            leaf_count: u32::try_from(leaves.len())
                .map_err(|_| js_err(VaultError::InvalidInput("too many objects")))?,
            devices,
            kdf: self.inner.kdf_params(),
            prev_manifest_hash: hex_to_32(prev_hash)?,
        };
        Ok(manifest::seal(&m, &self.inner.manifest_key()).to_vec())
    }

    /// Run V1-V10 against a manifest the server returned.
    ///
    /// Throws on the first failure, with the check's name in the message. A throw
    /// is a hard stop, never a retryable error. Returns the verified roster with
    /// each entry's standing, so the interface can show who is approved without a
    /// second trip through the core.
    #[wasm_bindgen(js_name = verifyManifest)]
    #[allow(clippy::too_many_arguments)]
    pub fn verify_manifest(
        &self,
        envelope: &[u8],
        our_device: &str,
        our_legacy_device: &str,
        last_counter: f64,
        last_hash: &str,
        last_envelope: Option<Vec<u8>>,
        leaves: JsValue,
        live_before: JsValue,
    ) -> Result<JsValue, JsError> {
        let leaves = leaves_from(leaves)?;
        let before: Vec<LeafInput> = serde_wasm_bindgen::from_value(live_before)
            .map_err(|_| js_err(VaultError::InvalidInput("previous object list")))?;
        let live_before = before
            .into_iter()
            .map(|l| {
                Ok((
                    crate::record::id_from_text(&l.id).map_err(js_err)?,
                    ObjectKind::from_u8(l.kind).map_err(js_err)?,
                ))
            })
            .collect::<Result<Vec<_>, JsError>>()?;

        let last_seen = if last_counter > 0.0 {
            Some(Head { counter: last_counter as u64, envelope_hash: hex_to_32(last_hash)? })
        } else {
            None
        };
        let legacy = if our_legacy_device.is_empty() { None } else { Some(hex_to_32(our_legacy_device)?) };
        // V5's floor: the generation of the last manifest verified here. With
        // no stored head, any generation is a first sighting.
        let floor = match last_envelope.as_deref() {
            Some(env) if last_seen.is_some() => manifest::envelope_key_generation(env).map_err(js_err)?,
            _ => 0,
        };
        let expect = manifest::Expect {
            vault_id: &self.inner.vault_id(),
            key_generation: floor,
            our_device: &hex_to_32(our_device)?,
            last_seen,
            local_leaves: &leaves,
            live_before: &live_before,
            last_seen_envelope: last_envelope.as_deref(),
            our_legacy_device: legacy,
            // No stored head means this device has never verified this vault.
            first_contact: last_counter <= 0.0,
        };
        let keys = self.inner.manifest_verifiers().map_err(js_err)?;
        let v = manifest::verify(envelope, &keys, &expect).map_err(js_err)?;
        serde_wasm_bindgen::to_value(&verified_out(&v))
            .map_err(|_| js_err(VaultError::InvalidInput("verification result")))
    }

    /// Check other devices' attestations against our own: F1 and F3.
    #[wasm_bindgen(js_name = checkFork)]
    pub fn check_fork(&self, ours: JsValue, echoed: JsValue, others: JsValue) -> Result<(), JsError> {
        let ours: AttInput =
            serde_wasm_bindgen::from_value(ours).map_err(|_| js_err(VaultError::InvalidInput("attestation")))?;
        let ours = parse_attestation(ours)?;
        let echoed: Option<AttInput> = serde_wasm_bindgen::from_value(echoed)
            .map_err(|_| js_err(VaultError::InvalidInput("attestation")))?;
        let echoed = echoed.map(parse_attestation).transpose()?;
        let others: Vec<AttInput> = serde_wasm_bindgen::from_value(others)
            .map_err(|_| js_err(VaultError::InvalidInput("attestation list")))?;
        let others = others.into_iter().map(parse_attestation).collect::<Result<Vec<_>, JsError>>()?;

        manifest::check_fork(&ours, echoed.as_ref(), &others).map_err(js_err)
    }

    // --------------------------------------------------------- guarded items

    /// Guard an item (Part IX §3). `guardians` is `[{signPub, dhPub}]`, taken by
    /// the caller from the verified roster. With `dual`, exactly two guardians
    /// must be given and both will be needed every time.
    pub fn guard(&mut self, id: &str, guardians: JsValue, dual: bool, now_ms: f64) -> Result<SaveResult, JsError> {
        let id = crate::record::id_from_text(id).map_err(js_err)?;
        let gs = guardians_from(guardians)?;
        let saved = if dual {
            let [a, b] = gs.as_slice() else {
                return Err(js_err(VaultError::InvalidInput("dual control needs exactly two guardians")));
            };
            self.inner.guard(&id, Policy::Dual(a, b), ms(now_ms))
        } else {
            self.inner.guard(&id, Policy::Any(&gs), ms(now_ms))
        }
        .map_err(js_err)?;
        Ok(SaveResult { id: crate::record::id_to_text(&saved.id), revision: saved.revision as f64, envelope: saved.envelope })
    }

    /// Public facts about a guarded item, for building a request: its ephemeral
    /// key, its policy, which guardians can open it. `null` if it is not guarded.
    #[wasm_bindgen(js_name = guardedInfo)]
    pub fn guarded_info(&self, id: &str) -> Result<JsValue, JsError> {
        let id = crate::record::id_from_text(id).map_err(js_err)?;
        let Some(b) = self.inner.guarded_blob(&id).map_err(js_err)? else {
            return Ok(JsValue::NULL);
        };
        let current = self.inner.recovery_guard_public();
        let out = GuardedInfoOut {
            e_pub: to_hex(&b.e_pub),
            dual: b.policy == crate::guarded::POLICY_DUAL,
            guardian_ids: b.guardian_ids().iter().map(|g| to_hex(g)).collect(),
            recovery_current: b.recovery_pub.is_some() && b.recovery_pub == current,
        };
        serde_wasm_bindgen::to_value(&out).map_err(|_| js_err(VaultError::InvalidInput("guarded info")))
    }

    /// Open a guarded item with a guardian's `Z` **and ratchet it in the same
    /// call**. There is deliberately no binding that opens without ratcheting:
    /// the ratchet is what kills the `Z` a guardian just released, and a caller
    /// that could skip it would leave that `Z` valid.
    ///
    /// For a dual-control item pass both `Z` values; for any other, pass the one
    /// guardian's id and leave `z_b` empty.
    #[wasm_bindgen(js_name = openGuarded)]
    #[allow(clippy::too_many_arguments)]
    pub fn open_guarded(
        &mut self,
        id: &str,
        guardian_id: &str,
        z_a: &[u8],
        z_b: &[u8],
        ratchet_guardians: JsValue,
        now_ms: f64,
    ) -> Result<GuardedOpen, JsError> {
        let rid = crate::record::id_from_text(id).map_err(js_err)?;
        let za: [u8; 32] = z_a.try_into().map_err(|_| js_err(VaultError::InvalidInput("Z length")))?;
        let za = Zeroizing::new(za);
        let blob = self.inner.guarded_blob(&rid).map_err(js_err)?.ok_or_else(|| js_err(VaultError::InvalidInput("not guarded")))?;
        let dual = blob.policy == crate::guarded::POLICY_DUAL;

        let secret = if dual {
            let zb: [u8; 32] = z_b.try_into().map_err(|_| js_err(VaultError::InvalidInput("Z length")))?;
            let zb = Zeroizing::new(zb);
            self.inner.open_guarded_dual(&rid, &za, &zb)
        } else {
            let gid: [u8; 16] = hex_to_vec(guardian_id)?
                .try_into()
                .map_err(|_| js_err(VaultError::InvalidInput("guardian id")))?;
            self.inner.open_guarded(&rid, &gid, &za)
        }
        .map_err(js_err)?;

        let gs = guardians_from(ratchet_guardians)?;
        let saved = if dual {
            let [a, b] = gs.as_slice() else {
                return Err(js_err(VaultError::InvalidInput("dual control needs exactly two guardians")));
            };
            self.inner.ratchet(&rid, &secret, Policy::Dual(a, b), ms(now_ms))
        } else {
            self.inner.ratchet(&rid, &secret, Policy::Any(&gs), ms(now_ms))
        }
        .map_err(js_err)?;

        Ok(GuardedOpen {
            password: secret.password.to_string(),
            notes: secret.notes.to_string(),
            save: SaveResult {
                id: crate::record::id_to_text(&saved.id),
                revision: saved.revision as f64,
                envelope: saved.envelope,
            },
        })
    }

    /// Return a guarded item to standard tier. Needs the guardian's `Z`, exactly
    /// as opening it does: unguarding is opening, followed by storing plainly.
    #[wasm_bindgen(js_name = unguard)]
    pub fn unguard(&mut self, id: &str, guardian_id: &str, z_a: &[u8], z_b: &[u8], now_ms: f64) -> Result<SaveResult, JsError> {
        let rid = crate::record::id_from_text(id).map_err(js_err)?;
        let za: [u8; 32] = z_a.try_into().map_err(|_| js_err(VaultError::InvalidInput("Z length")))?;
        let blob = self.inner.guarded_blob(&rid).map_err(js_err)?.ok_or_else(|| js_err(VaultError::InvalidInput("not guarded")))?;
        let secret: Secret = if blob.policy == crate::guarded::POLICY_DUAL {
            let zb: [u8; 32] = z_b.try_into().map_err(|_| js_err(VaultError::InvalidInput("Z length")))?;
            self.inner.open_guarded_dual(&rid, &za, &zb)
        } else {
            let gid: [u8; 16] = hex_to_vec(guardian_id)?
                .try_into()
                .map_err(|_| js_err(VaultError::InvalidInput("guardian id")))?;
            self.inner.open_guarded(&rid, &gid, &za)
        }
        .map_err(js_err)?;
        let saved = self.inner.unguard(&rid, &secret, ms(now_ms)).map_err(js_err)?;
        Ok(SaveResult { id: crate::record::id_to_text(&saved.id), revision: saved.revision as f64, envelope: saved.envelope })
    }

    /// Every guardian lost, passphrase still known: open every guarded item with
    /// the recovery key and return it to standard tier (Part IX §5). Returns the
    /// re-encrypted items for the caller to store and sync.
    #[wasm_bindgen(js_name = downgradeWithRecovery)]
    pub fn downgrade_with_recovery(&mut self, words: &str, now_ms: f64) -> Result<SavedBatch, JsError> {
        let rk = crate::recovery::RecoveryKey::from_words(words).map_err(js_err)?;
        let before: Vec<[u8; 16]> = self
            .inner
            .search("")
            .into_iter()
            .filter(|s| s.guarded)
            .filter_map(|s| crate::record::id_from_text(&s.id).ok())
            .collect();
        let count = self.inner.downgrade_all_with_recovery(&rk, ms(now_ms)).map_err(js_err)?;
        let mut items = Vec::new();
        for id in before {
            // Re-sealed as a plain save so the caller gets an envelope to store.
            if self.inner.guarded_blob(&id).map_err(js_err)?.is_none() {
                let view = self.inner.view(&id).map_err(js_err)?;
                let input = crate::record::RecordInput {
                    title: view.title.to_owned(),
                    username: view.username.to_owned(),
                    password: self.inner.reveal(&id).map_err(js_err)?.to_owned(),
                    url: view.url.to_owned(),
                    notes: view.notes.to_owned(),
                    tags: view.tags.to_vec(),
                };
                let saved = self.inner.save(Some(id), &input, ms(now_ms)).map_err(js_err)?;
                items.push(saved);
            }
        }
        let _ = count;
        Ok(SavedBatch { items })
    }

    /// Guarded items not yet escrowed to the current recovery key.
    #[wasm_bindgen(js_name = guardedNeedingRecoveryRewrap)]
    pub fn guarded_needing_recovery_rewrap(&self) -> usize {
        self.inner.guarded_needing_new_recovery_wrap()
    }

    /// Tier A presence gate: confirm the passphrase without unlocking anything
    /// new. Runs the full KDF — which is the point: a presence check that is
    /// cheap to guess is not one.
    #[wasm_bindgen(js_name = verifyPassphrase)]
    pub fn verify_passphrase(&self, passphrase: &mut [u8]) -> bool {
        let header = self.inner.header_bytes();
        let ok = crate::session::Session::unlock(passphrase, &header)
            .map(|s| s.identity_public() == self.inner.identity_public())
            .unwrap_or(false);
        passphrase.zeroize();
        ok
    }

    /// A verified roster, with each entry's standing against this vault's roots.
    #[wasm_bindgen(js_name = rosterView)]
    pub fn roster_view(&self, envelope: &[u8]) -> Result<JsValue, JsError> {
        let keys = self.inner.manifest_verifiers().map_err(js_err)?;
        let m = manifest::verify_signature_only(envelope, &keys, &self.inner.vault_id()).map_err(js_err)?;
        let anchors = manifest::roots(&m);
        let out: Vec<RosterRow> = m
            .devices
            .iter()
            .map(|d| RosterRow {
                pubkey: to_hex(&d.pubkey),
                dh_pub: to_hex(&d.dh_pub),
                fingerprint: to_hex(&d.fingerprint()),
                role: d.role,
                platform: d.platform.clone(),
                name: self.inner.open_device_name(&d.name_enc).unwrap_or_default(),
                approved_at: d.approved_at as f64,
                revoked_at: d.revoked_at as f64,
                approved_by: to_hex(&d.approved_by),
                standing: standing_word(manifest::standing(&m, &d.pubkey, &anchors)).to_owned(),
            })
            .collect();
        serde_wasm_bindgen::to_value(&out).map_err(|_| js_err(VaultError::InvalidInput("roster")))
    }

    // ------------------------------------------------ recovery and rotation

    /// The vault's current key generation. Shown next to the rotation control so
    /// a rotation is visibly something that happened, not a no-op button.
    #[wasm_bindgen(js_name = keyGeneration)]
    pub fn key_generation(&self) -> u16 {
        self.inner.key_generation()
    }

    #[wasm_bindgen(js_name = hasRecoveryKey)]
    pub fn has_recovery_key(&self) -> bool {
        self.inner.has_recovery_key()
    }

    /// Issue a recovery key, replacing any existing one.
    ///
    /// Returns the 24 words once. The core does not retain them and there is no
    /// "show it again" — retaining it would mean the vault contained its own
    /// recovery key, which is not a recovery key.
    ///
    /// The caller must persist `header()` afterwards, or the wrapping is lost
    /// and the words are worthless.
    #[wasm_bindgen(js_name = setRecoveryKey)]
    pub fn set_recovery_key(&mut self) -> Result<String, JsError> {
        let rk = self.inner.set_recovery_key().map_err(js_err)?;
        Ok(rk.to_words().map_err(js_err)?.to_string())
    }

    /// Change the master passphrase. Cheap: the VEK is re-wrapped, not replaced,
    /// so no record is touched and no other device has to do anything.
    ///
    /// Any recovery key is retired by this, because the recovery wrapping binds
    /// the KDF parameters. `hasRecoveryKey()` afterwards says so, and the caller
    /// is expected to offer a new one rather than let the user believe the old
    /// words still work.
    #[wasm_bindgen(js_name = changePassphrase)]
    pub fn change_passphrase(&mut self, passphrase: &mut [u8], profile: &str) -> Result<(), JsError> {
        let kdf = match profile {
            "desktop" => KdfParams::DESKTOP_2026,
            "mobile" => KdfParams::MOBILE_2026,
            _ => {
                passphrase.zeroize();
                return Err(js_err(VaultError::InvalidInput("unknown KDF profile")));
            }
        };
        let r = self.inner.change_passphrase(passphrase, kdf);
        passphrase.zeroize();
        r.map_err(js_err)
    }

    /// Rotate the vault key (Part II §8).
    ///
    /// Every record is re-encrypted; documents keep their bodies and have only
    /// their content-key wrapping moved. `stored` must contain every document
    /// header the vault holds, or the rotation is refused rather than leaving
    /// one behind.
    pub fn rotate(
        &mut self,
        passphrase: &mut [u8],
        profile: &str,
        now_ms: f64,
        stored: &StoredObjects,
    ) -> Result<RotationResult, JsError> {
        let kdf = match profile {
            "desktop" => KdfParams::DESKTOP_2026,
            "mobile" => KdfParams::MOBILE_2026,
            _ => {
                passphrase.zeroize();
                return Err(js_err(VaultError::InvalidInput("unknown KDF profile")));
            }
        };
        let r = self.inner.rotate(passphrase, kdf, ms(now_ms), &stored.files);
        passphrase.zeroize();
        let rotated = r.map_err(js_err)?;
        let words = rotated.recovery_key.to_words().map_err(js_err)?.to_string();
        Ok(RotationResult { inner: rotated, words: Some(words) })
    }

    /// Lock: zeroize decrypted records, then the subkeys, then the vault key,
    /// before this handle is dropped. Calling any other method afterwards is a
    /// JavaScript error, because the handle is consumed.
    pub fn lock(mut self) {
        self.inner.wipe();
    }

    /// Decrypt a stored envelope into the session. `id` is the storage key.
    pub fn load(&mut self, id: &str, envelope: &[u8]) -> Result<(), JsError> {
        let id = id_from_text(id).map_err(js_err)?;
        self.inner.load(id, envelope).map_err(js_err)
    }

    /// Create (`id` undefined) or update a record. Returns the envelope to persist.
    pub fn save(&mut self, id: Option<String>, input: JsValue, now_ms: f64) -> Result<SaveResult, JsError> {
        let id = id.as_deref().map(id_from_text).transpose().map_err(js_err)?;
        let input: RecordInput = serde_wasm_bindgen::from_value(input)
            .map_err(|_| js_err(VaultError::InvalidInput("record fields")))?;
        let saved = self.inner.save(id, &input, ms(now_ms)).map_err(js_err)?;
        Ok(SaveResult { id: id_to_text(&saved.id), revision: saved.revision as f64, envelope: saved.envelope })
    }

    pub fn remove(&mut self, id: &str) -> Result<(), JsError> {
        let id = id_from_text(id).map_err(js_err)?;
        self.inner.remove(&id).map_err(js_err)
    }

    pub fn search(&self, query: &str) -> Result<JsValue, JsError> {
        serde_wasm_bindgen::to_value(&self.inner.search(query))
            .map_err(|_| js_err(VaultError::Malformed("serialization")))
    }

    /// Record fields for display — without the password.
    pub fn view(&self, id: &str) -> Result<JsValue, JsError> {
        let id = id_from_text(id).map_err(js_err)?;
        let v = self.inner.view(&id).map_err(js_err)?;
        serde_wasm_bindgen::to_value(&v).map_err(|_| js_err(VaultError::Malformed("serialization")))
    }

    /// The only call that moves a password out of the core.
    pub fn reveal(&self, id: &str) -> Result<String, JsError> {
        let id = id_from_text(id).map_err(js_err)?;
        self.inner.reveal(&id).map(str::to_owned).map_err(js_err)
    }

    // ---------------------------------------------------------------- shared vaults
    //
    // docs/ORGANIZATIONS_PLAN.md, layer 2. Ids are canonical UUID text, keys and
    // sealed blobs are bytes. As for personal items, only `sharedReveal` returns a password.

    /// This person's sharing public key (32 bytes), published so others can grant to it.
    #[wasm_bindgen(js_name = sharingPublicKey)]
    pub fn sharing_public_key(&self) -> Result<Vec<u8>, JsError> {
        Ok(self.inner.sharing_public_key().map_err(js_err)?.to_vec())
    }

    /// "xxxx xxxx xxxx xxxx" for a sharing public key, for two people to compare.
    #[wasm_bindgen(js_name = sharingFingerprint)]
    pub fn sharing_fingerprint(public_key: &[u8]) -> Result<String, JsError> {
        let k: [u8; 32] = public_key.try_into().map_err(|_| js_err(VaultError::InvalidInput("public key length")))?;
        Ok(crate::shared::fingerprint(&k))
    }

    #[wasm_bindgen(js_name = sharedCreate)]
    pub fn shared_create(&mut self, name: &str, now_ms: f64) -> Result<SharedCreatedResult, JsError> {
        let c = self.inner.shared_create(name, ms(now_ms)).map_err(js_err)?;
        Ok(SharedCreatedResult { id: id_to_text(&c.id), generation: c.generation, grant: c.grant, name: c.name })
    }

    #[wasm_bindgen(js_name = sharedLoadKey)]
    pub fn shared_load_key(&mut self, id: &str, generation: u16, grant: &[u8]) -> Result<(), JsError> {
        let id = id_from_text(id).map_err(js_err)?;
        self.inner.shared_load_key(&id, generation, grant).map_err(js_err)
    }

    /// The current key sealed for `recipient` (their sharing public key). Returns the grant; its generation is `sharedGeneration`.
    #[wasm_bindgen(js_name = sharedGrant)]
    pub fn shared_grant(&self, id: &str, recipient: &[u8]) -> Result<Vec<u8>, JsError> {
        let id = id_from_text(id).map_err(js_err)?;
        let k: [u8; 32] = recipient.try_into().map_err(|_| js_err(VaultError::InvalidInput("public key length")))?;
        Ok(self.inner.shared_grant(&id, &k).map_err(js_err)?.1)
    }

    #[wasm_bindgen(js_name = sharedGeneration)]
    pub fn shared_generation(&self, id: &str) -> Result<u16, JsError> {
        let id = id_from_text(id).map_err(js_err)?;
        self.inner.shared_generation(&id).map_err(js_err)
    }

    /// New key generation. Returns the grant for this person; the re-sealed items
    /// come from `sharedRotatedItems` on the result.
    #[wasm_bindgen(js_name = sharedRotate)]
    pub fn shared_rotate(&mut self, id: &str) -> Result<SharedRotated, JsError> {
        let id = id_from_text(id).map_err(js_err)?;
        let (generation, grant, items) = self.inner.shared_rotate(&id).map_err(js_err)?;
        Ok(SharedRotated {
            generation,
            grant,
            items: items
                .into_iter()
                .map(|s| SaveResult { id: id_to_text(&s.id), revision: s.revision as f64, envelope: s.envelope })
                .collect(),
        })
    }

    #[wasm_bindgen(js_name = sharedSealName)]
    pub fn shared_seal_name(&self, id: &str, name: &str) -> Result<Vec<u8>, JsError> {
        let id = id_from_text(id).map_err(js_err)?;
        Ok(self.inner.shared_seal_name(&id, name).map_err(js_err)?.1)
    }

    #[wasm_bindgen(js_name = sharedOpenName)]
    pub fn shared_open_name(&self, id: &str, generation: u16, sealed: &[u8]) -> Result<String, JsError> {
        let id = id_from_text(id).map_err(js_err)?;
        self.inner.shared_open_name(&id, generation, sealed).map_err(js_err)
    }

    #[wasm_bindgen(js_name = sharedLoadItem)]
    pub fn shared_load_item(&mut self, id: &str, item_id: &str, revision: f64, generation: u16, envelope: &[u8]) -> Result<(), JsError> {
        let id = id_from_text(id).map_err(js_err)?;
        let item_id = id_from_text(item_id).map_err(js_err)?;
        self.inner.shared_load_item(&id, &item_id, ms(revision), generation, envelope).map_err(js_err)
    }

    #[wasm_bindgen(js_name = sharedSave)]
    pub fn shared_save(&mut self, id: &str, item_id: Option<String>, input: JsValue, now_ms: f64) -> Result<SaveResult, JsError> {
        let id = id_from_text(id).map_err(js_err)?;
        let item_id = item_id.as_deref().map(id_from_text).transpose().map_err(js_err)?;
        let input: RecordInput =
            serde_wasm_bindgen::from_value(input).map_err(|_| js_err(VaultError::InvalidInput("record fields")))?;
        let saved = self.inner.shared_save(&id, item_id, &input, ms(now_ms)).map_err(js_err)?;
        Ok(SaveResult { id: id_to_text(&saved.id), revision: saved.revision as f64, envelope: saved.envelope })
    }

    /// Remove an item here; returns the revision for its tombstone.
    #[wasm_bindgen(js_name = sharedRemove)]
    pub fn shared_remove(&mut self, id: &str, item_id: &str) -> Result<f64, JsError> {
        let id = id_from_text(id).map_err(js_err)?;
        let item_id = id_from_text(item_id).map_err(js_err)?;
        Ok(self.inner.shared_remove(&id, &item_id).map_err(js_err)? as f64)
    }

    #[wasm_bindgen(js_name = sharedSearch)]
    pub fn shared_search(&self, id: &str, query: &str) -> Result<JsValue, JsError> {
        let id = id_from_text(id).map_err(js_err)?;
        serde_wasm_bindgen::to_value(&self.inner.shared_search(&id, query).map_err(js_err)?)
            .map_err(|_| js_err(VaultError::Malformed("serialization")))
    }

    #[wasm_bindgen(js_name = sharedView)]
    pub fn shared_view(&self, id: &str, item_id: &str) -> Result<JsValue, JsError> {
        let id = id_from_text(id).map_err(js_err)?;
        let item_id = id_from_text(item_id).map_err(js_err)?;
        let v = self.inner.shared_view(&id, &item_id).map_err(js_err)?;
        serde_wasm_bindgen::to_value(&v).map_err(|_| js_err(VaultError::Malformed("serialization")))
    }

    /// The only call that moves a shared password out of the core.
    #[wasm_bindgen(js_name = sharedReveal)]
    pub fn shared_reveal(&self, id: &str, item_id: &str) -> Result<String, JsError> {
        let id = id_from_text(id).map_err(js_err)?;
        let item_id = id_from_text(item_id).map_err(js_err)?;
        self.inner.shared_reveal(&id, &item_id).map(str::to_owned).map_err(js_err)
    }

    #[wasm_bindgen(js_name = sharedForget)]
    pub fn shared_forget(&mut self, id: &str) -> Result<(), JsError> {
        let id = id_from_text(id).map_err(js_err)?;
        self.inner.shared_forget(&id);
        Ok(())
    }

    // ---------------------------------------------------------------- documents

    #[wasm_bindgen(js_name = beginFile)]
    pub fn begin_file(&self, total_len: f64, now_ms: f64) -> Result<FileUpload, JsError> {
        if !total_len.is_finite() || total_len < 0.0 {
            return Err(js_err(VaultError::InvalidInput("file length")));
        }
        let (file_id, writer) = self.inner.begin_file(ms(now_ms), total_len as u64).map_err(js_err)?;
        Ok(FileUpload { writer: Some(writer), file_id, ready: Vec::new(), finished: None })
    }

    /// Register a completed upload so it appears in listings.
    #[wasm_bindgen(js_name = commitFile)]
    pub fn commit_file(&mut self, upload: &FileUpload) -> Result<(), JsError> {
        let done = upload
            .finished
            .as_ref()
            .ok_or_else(|| js_err(VaultError::InvalidInput("upload not finished")))?;
        self.inner.register_file(upload.file_id, done);
        Ok(())
    }

    #[wasm_bindgen(js_name = loadFile)]
    pub fn load_file(&mut self, id: &str, header: &[u8], revision: f64) -> Result<(), JsError> {
        let id = id_from_text(id).map_err(js_err)?;
        self.inner.load_file(id, header, ms(revision).max(1)).map_err(js_err)
    }

    #[wasm_bindgen(js_name = openFile)]
    pub fn open_file(&self, id: &str, header: &[u8]) -> Result<FileDownload, JsError> {
        let id = id_from_text(id).map_err(js_err)?;
        let reader = self.inner.open_file(&id, header).map_err(js_err)?;
        Ok(FileDownload { reader })
    }

    #[wasm_bindgen(js_name = removeFile)]
    pub fn remove_file(&mut self, id: &str) -> Result<u32, JsError> {
        let id = id_from_text(id).map_err(js_err)?;
        self.inner.remove_file(&id).map_err(js_err)
    }

    #[wasm_bindgen(js_name = fileCount)]
    pub fn file_count(&self) -> usize {
        self.inner.file_count()
    }

    #[wasm_bindgen(js_name = searchFiles)]
    pub fn search_files(&self, query: &str) -> Result<JsValue, JsError> {
        serde_wasm_bindgen::to_value(&self.inner.search_files(query))
            .map_err(|_| js_err(VaultError::Malformed("serialization")))
    }

    /// Maximum plaintext chunk size the page should slice with.
    #[wasm_bindgen(js_name = fileChunkSize)]
    pub fn file_chunk_size(&self) -> u32 {
        crate::file::CHUNK_SIZE as u32
    }
}

/// Streaming upload. The page slices the file and feeds one piece at a time, so
/// a 2 GiB document never exists in memory in one piece.
#[wasm_bindgen]
pub struct FileUpload {
    writer: Option<FileWriter>,
    file_id: [u8; 16],
    ready: Vec<Vec<u8>>,
    finished: Option<FinishedFile>,
}

#[wasm_bindgen]
impl FileUpload {
    #[wasm_bindgen(js_name = fileId)]
    pub fn file_id(&self) -> String {
        id_to_text(&self.file_id)
    }

    #[wasm_bindgen(js_name = chunkCount)]
    pub fn chunk_count(&self) -> u32 {
        self.writer.as_ref().map_or(0, FileWriter::chunk_count)
    }

    /// Feed plaintext. Sealed chunks are queued; drain them with `takeChunk`.
    pub fn push(&mut self, data: &[u8]) -> Result<(), JsError> {
        let w = self.writer.as_mut().ok_or_else(|| js_err(VaultError::InvalidInput("upload finished")))?;
        let produced = w.push(data).map_err(js_err)?;
        self.ready.extend(produced);
        Ok(())
    }

    /// Pad, seal the remaining chunks and build the header.
    pub fn finish(&mut self, filename: &str, mime_type: &str, now_ms: f64) -> Result<(), JsError> {
        let w = self.writer.take().ok_or_else(|| js_err(VaultError::InvalidInput("upload finished")))?;
        let done = w.finish(filename, mime_type, ms(now_ms)).map_err(js_err)?;
        self.ready.extend(done.chunks.iter().cloned());
        self.finished = Some(done);
        Ok(())
    }

    /// Drain one sealed chunk, oldest first. Returns undefined when empty.
    #[wasm_bindgen(js_name = takeChunk)]
    pub fn take_chunk(&mut self) -> Option<Vec<u8>> {
        if self.ready.is_empty() {
            None
        } else {
            Some(self.ready.remove(0))
        }
    }

    pub fn header(&self) -> Result<Vec<u8>, JsError> {
        self.finished
            .as_ref()
            .map(|f| f.header.clone())
            .ok_or_else(|| js_err(VaultError::InvalidInput("upload not finished")))
    }
}

/// Streaming download for one stored document.
#[wasm_bindgen]
pub struct FileDownload {
    reader: FileReader,
}

#[wasm_bindgen]
impl FileDownload {
    #[wasm_bindgen(js_name = chunkCount)]
    pub fn chunk_count(&self) -> u32 {
        self.reader.chunk_count()
    }

    #[wasm_bindgen(js_name = byteLength)]
    pub fn byte_length(&self) -> f64 {
        self.reader.metadata().true_byte_length as f64
    }

    pub fn filename(&self) -> String {
        self.reader.metadata().filename.clone()
    }

    #[wasm_bindgen(js_name = mimeType)]
    pub fn mime_type(&self) -> String {
        self.reader.metadata().mime_type.clone()
    }

    #[wasm_bindgen(js_name = contentHash)]
    pub fn content_hash(&self) -> String {
        self.reader.metadata().content_hash.clone()
    }

    /// Decrypt one chunk. Padding is trimmed from the final chunk.
    #[wasm_bindgen(js_name = decryptChunk)]
    pub fn decrypt_chunk(&self, index: u32, ciphertext: &[u8]) -> Result<Vec<u8>, JsError> {
        self.reader.decrypt_chunk(index, ciphertext).map(|p| p.to_vec()).map_err(js_err)
    }
}

/// One object as the page describes it to the core. Ids and hashes are hex so
/// the boundary stays plain JSON — no typed-array marshalling to get wrong.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct LeafInput {
    kind: u8,
    id: String,
    revision: f64,
    is_tombstone: bool,
    content_hash: String,
}

fn hex_to_32(s: &str) -> Result<[u8; 32], JsError> {
    let mut out = [0u8; 32];
    if s.len() != 64 {
        return Err(js_err(VaultError::InvalidInput("expected 32 bytes of hex")));
    }
    for (i, pair) in s.as_bytes().chunks_exact(2).enumerate() {
        let hi = (pair[0] as char).to_digit(16);
        let lo = (pair[1] as char).to_digit(16);
        match (hi, lo) {
            (Some(h), Some(l)) => out[i] = ((h << 4) | l) as u8,
            _ => return Err(js_err(VaultError::InvalidInput("expected hex"))),
        }
    }
    Ok(out)
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
        s.push(char::from_digit(u32::from(b & 0x0f), 16).unwrap_or('0'));
    }
    s
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct AttInput {
    pubkey: String,
    counter: f64,
    envelope_hash: String,
    attested_at: f64,
    signature: String,
}

fn hex_to_64(s: &str) -> Result<[u8; 64], JsError> {
    let mut out = [0u8; 64];
    if s.len() != 128 {
        return Err(js_err(VaultError::InvalidInput("expected 64 bytes of hex")));
    }
    for (i, pair) in s.as_bytes().chunks_exact(2).enumerate() {
        let hi = (pair[0] as char).to_digit(16);
        let lo = (pair[1] as char).to_digit(16);
        match (hi, lo) {
            (Some(h), Some(l)) => out[i] = ((h << 4) | l) as u8,
            _ => return Err(js_err(VaultError::InvalidInput("expected hex"))),
        }
    }
    Ok(out)
}

/// An attestation whose signature does not verify is not weak evidence — it is
/// no evidence, and it must not reach the fork comparison at all.
fn parse_attestation(v: AttInput) -> Result<Attestation, JsError> {
    let a = Attestation {
        device_pubkey: hex_to_32(&v.pubkey)?,
        manifest_counter: v.counter as u64,
        envelope_hash: hex_to_32(&v.envelope_hash)?,
        attested_at: v.attested_at as u64,
    };
    a.verify(&hex_to_64(&v.signature)?).map_err(js_err)?;
    Ok(a)
}

/// One roster entry as it crosses the boundary. Keys, signatures and the
/// encrypted name are hex; none of it is secret.
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct DeviceInput {
    pubkey: String,
    platform: String,
    approved_at: f64,
    revoked_at: f64,
    #[serde(default = "default_role")]
    role: u8,
    #[serde(default)]
    dh_pub: String,
    #[serde(default)]
    approved_by: String,
    #[serde(default)]
    approval_sig: String,
    #[serde(default)]
    name_enc: String,
}

fn default_role() -> u8 {
    manifest::ROLE_DEVICE
}

fn hex_or_zero(s: &str) -> Result<[u8; 32], JsError> {
    if s.is_empty() {
        Ok([0u8; 32])
    } else {
        hex_to_32(s)
    }
}

fn hex_to_vec(s: &str) -> Result<Vec<u8>, JsError> {
    if s.len() % 2 != 0 {
        return Err(js_err(VaultError::InvalidInput("expected hex")));
    }
    s.as_bytes()
        .chunks_exact(2)
        .map(|p| {
            let hi = (p[0] as char).to_digit(16);
            let lo = (p[1] as char).to_digit(16);
            match (hi, lo) {
                (Some(h), Some(l)) => Ok(((h << 4) | l) as u8),
                _ => Err(js_err(VaultError::InvalidInput("expected hex"))),
            }
        })
        .collect()
}

fn roster_from(value: JsValue) -> Result<Vec<DeviceEntry>, JsError> {
    let roster: Vec<DeviceInput> =
        serde_wasm_bindgen::from_value(value).map_err(|e| JsError::new(&format!("device roster: {e}")))?;
    roster
        .into_iter()
        .map(|d| {
            Ok(DeviceEntry {
                pubkey: hex_to_32(&d.pubkey)?,
                platform: d.platform,
                approved_at: d.approved_at as u64,
                revoked_at: d.revoked_at as u64,
                role: d.role,
                dh_pub: hex_or_zero(&d.dh_pub)?,
                approved_by: hex_or_zero(&d.approved_by)?,
                approval_sig: hex_to_vec(&d.approval_sig)?,
                name_enc: hex_to_vec(&d.name_enc)?,
            })
        })
        .collect()
}

fn device_input(d: &DeviceEntry) -> DeviceInput {
    DeviceInput {
        pubkey: to_hex(&d.pubkey),
        platform: d.platform.clone(),
        approved_at: d.approved_at as f64,
        revoked_at: d.revoked_at as f64,
        role: d.role,
        dh_pub: to_hex(&d.dh_pub),
        approved_by: to_hex(&d.approved_by),
        approval_sig: to_hex(&d.approval_sig),
        name_enc: to_hex(&d.name_enc),
    }
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct VerifiedOut {
    counter: f64,
    envelope_hash: String,
    merkle_root: String,
    key_generation: u16,
    author_device: String,
    leaf_count: u32,
    devices: Vec<DeviceInput>,
}

fn verified_out(v: &manifest::Verified) -> VerifiedOut {
    VerifiedOut {
        counter: v.manifest.manifest_counter as f64,
        envelope_hash: to_hex(&v.envelope_hash),
        merkle_root: to_hex(&v.manifest.merkle_root),
        key_generation: v.manifest.key_generation,
        author_device: to_hex(&v.manifest.author_device),
        leaf_count: v.manifest.leaf_count,
        devices: v.manifest.devices.iter().map(device_input).collect(),
    }
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct GuardianInput {
    sign_pub: String,
    dh_pub: String,
}

fn guardians_from(value: JsValue) -> Result<Vec<Guardian>, JsError> {
    let list: Vec<GuardianInput> =
        serde_wasm_bindgen::from_value(value).map_err(|_| js_err(VaultError::InvalidInput("guardian list")))?;
    list.iter().map(|g| Ok(Guardian::new(&hex_to_32(&g.sign_pub)?, &hex_to_32(&g.dh_pub)?))).collect()
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct GuardedInfoOut {
    e_pub: String,
    dual: bool,
    guardian_ids: Vec<String>,
    /// Escrowed to the recovery key currently in force.
    recovery_current: bool,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct RosterRow {
    pubkey: String,
    dh_pub: String,
    fingerprint: String,
    role: u8,
    platform: String,
    name: String,
    approved_at: f64,
    revoked_at: f64,
    approved_by: String,
    standing: String,
}

fn standing_word(s: manifest::Standing) -> &'static str {
    match s {
        manifest::Standing::Approved => "approved",
        manifest::Standing::Pending => "pending",
        manifest::Standing::Revoked => "revoked",
        manifest::Standing::Untrusted => "untrusted",
        manifest::Standing::NotInRoster => "absent",
    }
}

fn leaves_from(value: JsValue) -> Result<Vec<Leaf>, JsError> {
    // The serde message is included: a leaf carries an object id, a revision and
    // a hash of ciphertext — all of which the server already has — and without it
    // a shape mismatch here is undebuggable. No field of a leaf is secret.
    let input: Vec<LeafInput> = serde_wasm_bindgen::from_value(value)
        .map_err(|e| JsError::new(&format!("leaf list: {e}")))?;
    input
        .into_iter()
        .map(|l| {
            Ok(Leaf {
                kind: ObjectKind::from_u8(l.kind).map_err(js_err)?,
                id: crate::record::id_from_text(&l.id).map_err(js_err)?,
                revision: l.revision as u64,
                is_tombstone: l.is_tombstone,
                content_hash: hex_to_32(&l.content_hash)?,
            })
        })
        .collect()
}

/// An account identity key (Part III §1b), derived and then used inside the
/// worker. The page asks for a signature; it never sees the key, and there is no
/// binding here that returns one.
#[wasm_bindgen]
pub struct AccountKey {
    inner: AccountIdentity,
}

#[wasm_bindgen]
impl AccountKey {
    /// Derive from the passphrase and the salt the server issued for this
    /// account. `passphrase` is zeroized before return, as everywhere else.
    pub fn derive(
        passphrase: &mut [u8],
        salt: &[u8],
        mem_kib: u32,
        iterations: u32,
        parallelism: u8,
    ) -> Result<AccountKey, JsError> {
        let fixed: Result<[u8; crate::kdf::SALT_LEN], _> = salt.try_into();
        let Ok(salt) = fixed else {
            passphrase.zeroize();
            return Err(js_err(VaultError::InvalidInput("account salt length")));
        };
        let params = KdfParams { mem_kib, iterations, parallelism };
        let r = AccountIdentity::derive(passphrase, &salt, &params);
        passphrase.zeroize();
        r.map(|inner| AccountKey { inner }).map_err(js_err)
    }

    #[wasm_bindgen(js_name = publicKey)]
    pub fn public_key(&self) -> Vec<u8> {
        self.inner.public_key().to_vec()
    }

    pub fn sign(&self, purpose: &str, label: &str, challenge: &[u8]) -> Result<Vec<u8>, JsError> {
        let purpose = Purpose::parse(purpose).map_err(js_err)?;
        self.inner.sign(purpose, label, challenge).map(|s| s.to_vec()).map_err(js_err)
    }
}

/// Everything a vault currently holds in storage, handed to the core before a
/// rotation or a recovery.
///
/// Built up one object at a time rather than marshalled as an array of byte
/// arrays, which keeps the boundary simple and avoids a copy of every envelope
/// through an intermediate JS structure.
///
/// **Why the core insists on being given this:** a rotation re-encrypts what it
/// is holding. Anything left in storage and not handed over would stay sealed
/// under a key that is about to be destroyed, and nothing would report it until
/// somebody opened the vault and found it half empty.
#[wasm_bindgen]
#[derive(Default)]
pub struct StoredObjects {
    records: Vec<([u8; 16], Vec<u8>)>,
    files: Vec<([u8; 16], Vec<u8>)>,
}

#[wasm_bindgen]
impl StoredObjects {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }

    #[wasm_bindgen(js_name = addRecord)]
    pub fn add_record(&mut self, id: &str, envelope: &[u8]) -> Result<(), JsError> {
        self.records.push((crate::record::id_from_text(id).map_err(js_err)?, envelope.to_vec()));
        Ok(())
    }

    #[wasm_bindgen(js_name = addFile)]
    pub fn add_file(&mut self, id: &str, header: &[u8]) -> Result<(), JsError> {
        self.files.push((crate::record::id_from_text(id).map_err(js_err)?, header.to_vec()));
        Ok(())
    }
}

/// The result of a rotation: a new header, every object re-encrypted, and the
/// new recovery key.
///
/// The caller must persist the objects **before** the header. A header naming a
/// generation whose records were never stored is a vault that will not open.
#[wasm_bindgen]
pub struct RotationResult {
    inner: Rotated,
    words: Option<String>,
}

#[wasm_bindgen]
impl RotationResult {
    pub fn header(&self) -> Vec<u8> {
        self.inner.header.clone()
    }

    #[wasm_bindgen(js_name = keyGeneration)]
    pub fn key_generation(&self) -> u16 {
        self.inner.key_generation
    }

    #[wasm_bindgen(js_name = recordCount)]
    pub fn record_count(&self) -> usize {
        self.inner.records.len()
    }

    #[wasm_bindgen(js_name = recordId)]
    pub fn record_id(&self, i: usize) -> Result<String, JsError> {
        self.inner
            .records
            .get(i)
            .map(|r| crate::record::id_to_text(&r.id))
            .ok_or_else(|| js_err(VaultError::NotFound))
    }

    #[wasm_bindgen(js_name = recordEnvelope)]
    pub fn record_envelope(&self, i: usize) -> Result<Vec<u8>, JsError> {
        self.inner.records.get(i).map(|r| r.envelope.clone()).ok_or_else(|| js_err(VaultError::NotFound))
    }

    #[wasm_bindgen(js_name = fileCount)]
    pub fn file_count(&self) -> usize {
        self.inner.files.len()
    }

    #[wasm_bindgen(js_name = fileId)]
    pub fn file_id(&self, i: usize) -> Result<String, JsError> {
        self.inner
            .files
            .get(i)
            .map(|f| crate::record::id_to_text(&f.id))
            .ok_or_else(|| js_err(VaultError::NotFound))
    }

    #[wasm_bindgen(js_name = fileHeader)]
    pub fn file_header(&self, i: usize) -> Result<Vec<u8>, JsError> {
        self.inner.files.get(i).map(|f| f.envelope.clone()).ok_or_else(|| js_err(VaultError::NotFound))
    }

    /// The new recovery key, as 24 words. Available **once**: the second call
    /// returns nothing, so a caller cannot re-read it from a stale object and
    /// show it to somebody who has walked away from the screen.
    #[wasm_bindgen(js_name = takeRecoveryWords)]
    pub fn take_recovery_words(&mut self) -> Option<String> {
        self.words.take()
    }
}

/// A vault opened with its recovery key and not yet usable (Part V §3).
///
/// There is no accessor here that yields anything. The only thing this can do is
/// be finished, which forces a new passphrase, a rotation and a new recovery
/// key — so recovery cannot stop halfway and leave the vault as it was.
#[wasm_bindgen]
pub struct RecoverySession {
    inner: Option<Recovering>,
}

#[wasm_bindgen]
impl RecoverySession {
    /// Check a recovery key against a stored header. The checksum is validated
    /// before anything else, so a typo is a local error rather than a request.
    pub fn begin(words: &str, header: &[u8]) -> Result<RecoverySession, JsError> {
        let r = crate::session::Session::recover_begin(words, header).map_err(js_err)?;
        Ok(Self { inner: Some(r) })
    }

    /// Set a new passphrase, rotate the vault, and issue a new recovery key.
    ///
    /// `passphrase` is zeroized before return, as everywhere else. The caller
    /// gets back the rotation; it must then unlock with the new passphrase to
    /// obtain a usable vault, which is deliberate — the session that comes out
    /// of a recovery is built the same way every other session is.
    pub fn finish(
        &mut self,
        passphrase: &mut [u8],
        profile: &str,
        now_ms: f64,
        stored: &StoredObjects,
    ) -> Result<RotationResult, JsError> {
        let Some(recovering) = self.inner.take() else {
            passphrase.zeroize();
            return Err(js_err(VaultError::InvalidInput("this recovery has already been completed")));
        };
        let kdf = match profile {
            "desktop" => KdfParams::DESKTOP_2026,
            "mobile" => KdfParams::MOBILE_2026,
            _ => {
                passphrase.zeroize();
                return Err(js_err(VaultError::InvalidInput("unknown KDF profile")));
            }
        };
        let r = crate::session::Session::recover_finish(
            recovering,
            passphrase,
            kdf,
            ms(now_ms),
            &stored.records,
            &stored.files,
        );
        passphrase.zeroize();
        let (_session, rotated) = r.map_err(js_err)?;
        let words = rotated.recovery_key.to_words().map_err(js_err)?.to_string();
        Ok(RotationResult { inner: rotated, words: Some(words) })
    }
}

/// Assembles an `sns-backup/1` container (Part V §6).
///
/// Built up object by object for the same reason `StoredObjects` is: the worker
/// already holds every envelope, and pushing them across the boundary one at a
/// time avoids materialising the whole vault twice.
#[wasm_bindgen]
pub struct BackupWriter {
    contents: Contents,
}

#[wasm_bindgen]
impl BackupWriter {
    #[wasm_bindgen(constructor)]
    pub fn new(vault_header: &[u8]) -> BackupWriter {
        BackupWriter {
            contents: Contents { vault_header: vault_header.to_vec(), ..Contents::default() },
        }
    }

    #[wasm_bindgen(js_name = addRecord)]
    pub fn add_record(&mut self, id: &str, revision: f64, envelope: &[u8]) -> Result<(), JsError> {
        self.contents.records.push(BackedRecord {
            id: crate::record::id_from_text(id).map_err(js_err)?,
            revision: revision as u64,
            envelope: envelope.to_vec(),
        });
        Ok(())
    }

    /// Start a document. Chunks follow, in order, through `addChunk`.
    #[wasm_bindgen(js_name = addFile)]
    pub fn add_file(&mut self, id: &str, revision: f64, header: &[u8]) -> Result<(), JsError> {
        self.contents.files.push(BackedFile {
            id: crate::record::id_from_text(id).map_err(js_err)?,
            revision: revision as u64,
            header: header.to_vec(),
            chunks: Vec::new(),
        });
        Ok(())
    }

    /// Append a ciphertext chunk to the document most recently added.
    ///
    /// Order matters: a document's chunks are a STREAM, and a chunk out of place
    /// fails to decrypt rather than decrypting into the wrong bytes.
    #[wasm_bindgen(js_name = addChunk)]
    pub fn add_chunk(&mut self, ciphertext: &[u8]) -> Result<(), JsError> {
        let file = self
            .contents
            .files
            .last_mut()
            .ok_or_else(|| js_err(VaultError::InvalidInput("no document to attach a chunk to")))?;
        file.chunks.push(ciphertext.to_vec());
        Ok(())
    }

    #[wasm_bindgen(js_name = setManifest)]
    pub fn set_manifest(&mut self, envelope: &[u8]) {
        self.contents.manifest = envelope.to_vec();
    }

    /// Seal the container. `passphrase` is zeroized before return.
    pub fn seal(&mut self, passphrase: &mut [u8], now_ms: f64) -> Result<Vec<u8>, JsError> {
        self.contents.created_at = ms(now_ms);
        // Deliberately the desktop profile regardless of what the vault uses: a
        // backup file may sit somewhere for years, and it is opened once.
        let r = backup::write(passphrase, &self.contents, KdfParams::DESKTOP_2026, ms(now_ms));
        passphrase.zeroize();
        r.map_err(js_err)
    }
}

/// Reads an `sns-backup/1` container.
///
/// `describe` runs without any passphrase, so a person can be told what they are
/// about to restore before being asked to type anything.
#[wasm_bindgen]
pub struct BackupReader {
    contents: Contents,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct BackupDescription {
    backup_id: String,
    vault_id: String,
    key_generation: u16,
    kdf_memory_mib: u32,
}

#[wasm_bindgen]
impl BackupReader {
    /// Identify a container without opening it. Reports a damaged file as
    /// damaged, which a failed decryption cannot distinguish from a wrong
    /// passphrase.
    pub fn describe(container: &[u8]) -> Result<JsValue, JsError> {
        let info = backup::inspect(container).map_err(js_err)?.info;
        let out = BackupDescription {
            backup_id: crate::record::id_to_text(&info.backup_id),
            vault_id: crate::record::id_to_text(&info.vault_id),
            key_generation: info.key_generation,
            kdf_memory_mib: info.kdf.mem_kib / 1024,
        };
        serde_wasm_bindgen::to_value(&out).map_err(|_| js_err(VaultError::InvalidInput("backup description")))
    }

    /// Open a container. `passphrase` is zeroized before return.
    pub fn open(passphrase: &mut [u8], container: &[u8]) -> Result<BackupReader, JsError> {
        let r = backup::read(passphrase, container);
        passphrase.zeroize();
        Ok(BackupReader { contents: r.map_err(js_err)? })
    }

    #[wasm_bindgen(js_name = vaultHeader)]
    pub fn vault_header(&self) -> Vec<u8> {
        self.contents.vault_header.clone()
    }

    #[wasm_bindgen(js_name = createdAt)]
    pub fn created_at(&self) -> f64 {
        self.contents.created_at as f64
    }

    #[wasm_bindgen(js_name = recordCount)]
    pub fn record_count(&self) -> usize {
        self.contents.records.len()
    }

    #[wasm_bindgen(js_name = recordId)]
    pub fn record_id(&self, i: usize) -> Result<String, JsError> {
        self.contents
            .records
            .get(i)
            .map(|r| crate::record::id_to_text(&r.id))
            .ok_or_else(|| js_err(VaultError::NotFound))
    }

    #[wasm_bindgen(js_name = recordEnvelope)]
    pub fn record_envelope(&self, i: usize) -> Result<Vec<u8>, JsError> {
        self.contents.records.get(i).map(|r| r.envelope.clone()).ok_or_else(|| js_err(VaultError::NotFound))
    }

    #[wasm_bindgen(js_name = fileCount)]
    pub fn file_count(&self) -> usize {
        self.contents.files.len()
    }

    #[wasm_bindgen(js_name = fileId)]
    pub fn file_id(&self, i: usize) -> Result<String, JsError> {
        self.contents
            .files
            .get(i)
            .map(|f| crate::record::id_to_text(&f.id))
            .ok_or_else(|| js_err(VaultError::NotFound))
    }

    #[wasm_bindgen(js_name = fileRevision)]
    pub fn file_revision(&self, i: usize) -> Result<f64, JsError> {
        self.contents.files.get(i).map(|f| f.revision as f64).ok_or_else(|| js_err(VaultError::NotFound))
    }

    #[wasm_bindgen(js_name = fileHeader)]
    pub fn file_header(&self, i: usize) -> Result<Vec<u8>, JsError> {
        self.contents.files.get(i).map(|f| f.header.clone()).ok_or_else(|| js_err(VaultError::NotFound))
    }

    #[wasm_bindgen(js_name = fileChunkCount)]
    pub fn file_chunk_count(&self, i: usize) -> Result<usize, JsError> {
        self.contents.files.get(i).map(|f| f.chunks.len()).ok_or_else(|| js_err(VaultError::NotFound))
    }

    #[wasm_bindgen(js_name = fileChunk)]
    pub fn file_chunk(&self, i: usize, chunk: usize) -> Result<Vec<u8>, JsError> {
        self.contents
            .files
            .get(i)
            .and_then(|f| f.chunks.get(chunk))
            .cloned()
            .ok_or_else(|| js_err(VaultError::NotFound))
    }
}

/// The result of opening a guarded item: its secret fields, and the ratcheted
/// record the caller must store and sync straight away.
#[wasm_bindgen(getter_with_clone)]
pub struct GuardedOpen {
    pub password: String,
    pub notes: String,
    pub save: SaveResult,
}

/// Several re-encrypted records at once.
#[wasm_bindgen]
pub struct SavedBatch {
    items: Vec<crate::session::Saved>,
}

#[wasm_bindgen]
impl SavedBatch {
    pub fn count(&self) -> usize {
        self.items.len()
    }
    pub fn id(&self, i: usize) -> Result<String, JsError> {
        self.items.get(i).map(|s| crate::record::id_to_text(&s.id)).ok_or_else(|| js_err(VaultError::NotFound))
    }
    pub fn envelope(&self, i: usize) -> Result<Vec<u8>, JsError> {
        self.items.get(i).map(|s| s.envelope.clone()).ok_or_else(|| js_err(VaultError::NotFound))
    }
}

/// This device's own identity (Part III §4): an Ed25519 key and an X25519 key,
/// generated here and kept on this device.
///
/// A guardian is a `DeviceHandle` and nothing else — no `VaultHandle`, no VEK.
/// That is not an accident of the implementation; it is the property Tier B
/// rests on.
#[wasm_bindgen]
pub struct DeviceHandle {
    inner: DeviceKeys,
}

#[wasm_bindgen]
impl DeviceHandle {
    pub fn generate() -> Result<DeviceHandle, JsError> {
        Ok(DeviceHandle { inner: DeviceKeys::generate().map_err(js_err)? })
    }

    pub fn load(seed: &[u8]) -> Result<DeviceHandle, JsError> {
        let s: [u8; crate::device::SEED_LEN] =
            seed.try_into().map_err(|_| js_err(VaultError::InvalidInput("device seed length")))?;
        let s = Zeroizing::new(s);
        Ok(DeviceHandle { inner: DeviceKeys::from_seed(&s).map_err(js_err)? })
    }

    /// For the worker to persist on this device. Nothing else needs it.
    #[wasm_bindgen(js_name = exportSeed)]
    pub fn export_seed(&self) -> Vec<u8> {
        self.inner.seed().to_vec()
    }

    #[wasm_bindgen(js_name = signPublic)]
    pub fn sign_public(&self) -> String {
        to_hex(&self.inner.sign_public())
    }

    #[wasm_bindgen(js_name = dhPublic)]
    pub fn dh_public(&self) -> String {
        to_hex(&self.inner.dh_public())
    }

    pub fn fingerprint(&self) -> String {
        to_hex(&self.inner.fingerprint())
    }

    /// Sign `msg` under `domain`. Every message type in the relay protocol has
    /// its own domain.
    pub fn sign(&self, domain: &str, msg: &[u8]) -> String {
        to_hex(&self.inner.sign(domain.as_bytes(), msg))
    }

    /// Open a message sealed to this device.
    #[wasm_bindgen(js_name = openSealed)]
    pub fn open_sealed(&self, context: &str, sealed: &[u8]) -> Result<Vec<u8>, JsError> {
        crate::sealbox::open(&self.inner, context.as_bytes(), sealed).map(|p| p.to_vec()).map_err(js_err)
    }

    /// A guardian's half of opening a guarded item: `Z = X25519(g, E)`. Called
    /// only after a person has seen and approved the request.
    #[wasm_bindgen(js_name = guardianZ)]
    pub fn guardian_z(&self, e_pub: &str) -> Result<Vec<u8>, JsError> {
        crate::guarded::guardian_z(&self.inner, &hex_to_32(e_pub)?).map(|z| z.to_vec()).map_err(js_err)
    }

    /// Sign this device's head attestation (Part IV §4) with its own key.
    #[wasm_bindgen(js_name = signAttestation)]
    pub fn sign_attestation(&self, counter: f64, envelope_hash: &str, attested_at: f64) -> Result<String, JsError> {
        let a = Attestation {
            device_pubkey: self.inner.sign_public(),
            manifest_counter: counter as u64,
            envelope_hash: hex_to_32(envelope_hash)?,
            attested_at: ms(attested_at),
        };
        Ok(to_hex(&a.sign_device(&self.inner)))
    }

    /// Approve another device or a guardian into the roster: the signature that
    /// makes an approval an act of this device.
    #[wasm_bindgen(js_name = signApproval)]
    pub fn sign_approval(
        &self,
        vault_id: &str,
        subject_sign_pub: &str,
        subject_dh_pub: &str,
        role: u8,
        approved_at: f64,
    ) -> Result<String, JsError> {
        let vid = crate::record::id_from_text(vault_id).map_err(js_err)?;
        let fp = crate::device::fingerprint(&hex_to_32(subject_sign_pub)?, &hex_to_32(subject_dh_pub)?);
        let msg = manifest::approval_message(&vid, &fp, role, approved_at as u64);
        Ok(to_hex(&self.inner.sign(manifest::approval_domain(), &msg)))
    }
}

/// Seal a message to a device's X25519 key.
#[wasm_bindgen(js_name = sealTo)]
pub fn seal_to(dh_pub: &str, context: &str, msg: &[u8]) -> Result<Vec<u8>, JsError> {
    crate::sealbox::seal(&hex_to_32(dh_pub)?, context.as_bytes(), msg).map_err(js_err)
}

#[wasm_bindgen(js_name = verifySignature)]
pub fn verify_signature(sign_pub: &str, domain: &str, msg: &[u8], sig: &str) -> bool {
    let (Ok(pk), Ok(sig)) = (hex_to_32(sign_pub), hex_to_64(sig)) else { return false };
    crate::device::verify(&pk, domain.as_bytes(), msg, &sig).is_ok()
}

#[wasm_bindgen(js_name = fingerprintOf)]
pub fn fingerprint_of(sign_pub: &str, dh_pub: &str) -> Result<String, JsError> {
    Ok(to_hex(&crate::device::fingerprint(&hex_to_32(sign_pub)?, &hex_to_32(dh_pub)?)))
}

/// The six-digit short authentication string. `context` is whatever the two
/// sides agreed the ceremony is for; both must pass the same bytes.
#[wasm_bindgen(js_name = computeSas)]
pub fn compute_sas(fp_a: &str, fp_b: &str, context: &str, nonce: &[u8]) -> Result<String, JsError> {
    let n: [u8; crate::device::SESSION_NONCE_LEN] =
        nonce.try_into().map_err(|_| js_err(VaultError::InvalidInput("session nonce length")))?;
    Ok(crate::device::sas(&hex_to_32(fp_a)?, &hex_to_32(fp_b)?, context.as_bytes(), &n))
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct GuardianCheckOut {
    counter: f64,
    standing: String,
    /// The requester's roster entry, so the prompt can show what the vault
    /// calls it — not what the request claims.
    platform: String,
    guardians: Vec<DeviceInput>,
}

/// A guardian's check of a requester (Part IX §3 step 3): verify the manifest
/// with the vault identity key it was given at pairing, refuse a roster older
/// than one it has already seen, and follow the requester's approval chain to
/// the device it paired with.
#[wasm_bindgen(js_name = guardianCheck)]
pub fn guardian_check(
    envelope: &[u8],
    identity_pub: &str,
    vault_id: &str,
    last_counter: f64,
    requester: &str,
    anchors: JsValue,
) -> Result<JsValue, JsError> {
    let vid = crate::record::id_from_text(vault_id).map_err(js_err)?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(&hex_to_32(identity_pub)?)
        .map_err(|_| js_err(VaultError::InvalidInput("identity key")))?;
    let v = manifest::verify_for_guardian(envelope, &key, &vid, last_counter as u64).map_err(js_err)?;
    let anchors: Vec<String> =
        serde_wasm_bindgen::from_value(anchors).map_err(|_| js_err(VaultError::InvalidInput("anchors")))?;
    let anchors = anchors.iter().map(|a| hex_to_32(a)).collect::<Result<Vec<_>, JsError>>()?;
    let who = hex_to_32(requester)?;
    let st = manifest::standing(&v.manifest, &who, &anchors);
    let platform = v.manifest.device(&who).map(|d| d.platform.clone()).unwrap_or_default();
    let out = GuardianCheckOut {
        counter: v.manifest.manifest_counter as f64,
        standing: standing_word(st).to_owned(),
        platform,
        guardians: v
            .manifest
            .devices
            .iter()
            .filter(|d| d.role == manifest::ROLE_GUARDIAN)
            .map(device_input)
            .collect(),
    };
    serde_wasm_bindgen::to_value(&out).map_err(|_| js_err(VaultError::InvalidInput("guardian check")))
}

#[wasm_bindgen(js_name = generatePassword)]
pub fn generate_password(options: JsValue) -> Result<String, JsError> {
    let opts: GenOptions = if options.is_undefined() || options.is_null() {
        GenOptions::default()
    } else {
        serde_wasm_bindgen::from_value(options).map_err(|_| js_err(VaultError::InvalidInput("generator options")))?
    };
    generator::generate(&opts).map(|p| p.as_str().to_owned()).map_err(js_err)
}

#[wasm_bindgen(js_name = passwordEntropyBits)]
pub fn password_entropy_bits(options: JsValue) -> Result<f64, JsError> {
    let opts: GenOptions =
        serde_wasm_bindgen::from_value(options).map_err(|_| js_err(VaultError::InvalidInput("generator options")))?;
    Ok(opts.entropy_bits())
}

/// BLAKE3 of a stored ciphertext envelope, as hex.
///
/// This is the `content_hash` a manifest leaf commits to. It lives here so that
/// the hash the client computes and the hash the core verifies are the same
/// function — a second implementation in JavaScript would be a second chance to
/// disagree, and a disagreement here reads as an integrity failure.
#[wasm_bindgen(js_name = contentHash)]
pub fn content_hash(bytes: &[u8]) -> String {
    to_hex(blake3::hash(bytes).as_bytes())
}

/// The Argon2id parameters a new account key must be derived under, at minimum.
///
/// The server proposes parameters and the client has to use them, because the
/// key must be reproducible. That makes the proposal a decision the server gets
/// to make about how expensive guessing the user's passphrase will be — so the
/// client checks it against this, which comes from the core rather than from
/// anything on the wire.
#[wasm_bindgen(js_name = accountKdfPolicy)]
pub fn account_kdf_policy() -> JsValue {
    #[derive(serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Policy {
        mem_kib: u32,
        iterations: u32,
        parallelism: u8,
    }
    let p = KdfParams::DESKTOP_2026;
    serde_wasm_bindgen::to_value(&Policy {
        mem_kib: p.mem_kib,
        iterations: p.iterations,
        parallelism: p.parallelism,
    })
    .unwrap_or(JsValue::NULL)
}

#[wasm_bindgen(js_name = ladderLevel)]
pub fn ladder_level() -> u8 {
    crate::LADDER_LEVEL
}

#[wasm_bindgen(js_name = dataClass)]
pub fn data_class() -> String {
    crate::DATA_CLASS.to_owned()
}

#[wasm_bindgen(js_name = selfTest)]
pub fn self_test() -> Result<(), JsError> {
    crate::rng::self_test().map_err(js_err)
}
