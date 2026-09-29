# SNS Vault

## Master Product, Security and Technical Specification

**Version 2.0 · September 2026**

**Status: Phase 0 complete — specification frozen, implementation not started**

---

### Document purpose

This is the single authoritative specification for SNS Vault, a local-first, zero-knowledge vault for passwords and documents. It defines the threat model, the cryptographic architecture, the application architecture, the data model, synchronization and integrity, step-up authentication, recovery, deployment, compliance posture and the testing regime.

**This file is the single source of truth.** The specification was previously maintained as separate documents; those were folded into this one and removed. Edits are made here directly.

It is normative. Code follows it. Where implementation needs to differ, the specification changes first — with a version bump and a migration plan — never the other way round.

**Precedence:** where any part of this document conflicts with another, Part II (Cryptographic Specification) wins.

---

### The one-sentence property

> The server stores and transports encrypted material but never possesses the secret that turns that material into the user's passwords or documents — and it cannot lie about what the vault contains without being caught.

The second half of that sentence is what separates this design from the ordinary zero-knowledge vault. Encryption alone stops a server from *reading* the vault. It does not stop a server from substituting one record for another, serving an old revision, silently dropping a record, or telling two devices two different stories. Those attacks are addressed explicitly, and each one has a test.

---

## Contents

- [Part I. Threat Model](#part-i-threat-model)
- [Part II. Cryptographic Specification](#part-ii-cryptographic-specification)
- [Part III. Authentication, Device Identity and Approval](#part-iii-authentication-device-identity-and-approval)
- [Part IV. Synchronization and Integrity](#part-iv-synchronization-and-integrity)
- [Part V. Backup and Recovery](#part-v-backup-and-recovery)
- [Part VI. Metadata Privacy](#part-vi-metadata-privacy)
- [Part VII. Document Vault](#part-vii-document-vault)
- [Part VIII. Client Hardening](#part-viii-client-hardening)
- [Part IX. Step-Up Authentication and Guarded Items](#part-ix-step-up-authentication-and-guarded-items)
- [Part X. Supply Chain and Update Security](#part-x-supply-chain-and-update-security)
- [Part XI. Server and Infrastructure Security](#part-xi-server-and-infrastructure-security)
- [Part XII. Data Model](#part-xii-data-model)
- [Part XIII. API Specification](#part-xiii-api-specification)
- [Part XIV. Security Acceptance Tests](#part-xiv-security-acceptance-tests)
- [Part XV. Compliance Posture and Data Map](#part-xv-compliance-posture-and-data-map)
- [Part XVI. Adversary Testing Program](#part-xvi-adversary-testing-program)

---

## Architecture at a glance

```
┌──────────────────────── TRUSTED ────────────────────────┐
│  User device                                             │
│                                                          │
│  ┌──────────── webview (React + TypeScript) ──────────┐  │
│  │  UI only. Holds the fields currently on screen.    │  │
│  └───────────────────────┬────────────────────────────┘  │
│                          │ narrow typed IPC              │
│  ┌───────────────────────┴──── vault_core (Rust) ─────┐  │
│  │  master passphrase → Argon2id → MK → KEK           │  │
│  │  KEK unwraps VEK → record / file / index / meta    │  │
│  │      subkeys + the Ed25519 vault signing key       │  │
│  │  All AEAD · decrypted index · document streaming   │  │
│  │  Zeroizing + mlock'd · #![forbid(unsafe_code)]     │  │
│  └────────────────────────────────────────────────────┘  │
└──────────────────────────┬───────────────────────────────┘
                           │  ciphertext + signed manifests only
┌──────────────────────────┴──── UNTRUSTED / STORAGE ──────┐
│  API (Fastify)  ·  PostgreSQL  ·  Object storage  · Admin │
│                                                           │
│  Sees: object ids, revisions, padded sizes, timestamps,   │
│        device public keys, signed manifests, audit events │
│  Cannot see: any field, any filename, any document byte,  │
│        any folder or tag or device name, any key          │
│  Cannot forge: the manifest — signing needs the VEK       │
└───────────────────────────────────────────────────────────┘

        GUARDED ITEMS (Part IX) add a second required party:
        item key = f(VEK, Z) where Z comes only from a guardian
        device after a user-visible, biometric-confirmed approval.
        A compromised desktop holding the VEK still cannot open them.
```

---

## What this design does that the baseline does not

| Attack | Ordinary zero-knowledge vault | SNS Vault |
|---|---|---|
| Read the database | Defeated | Defeated |
| Swap record A's ciphertext into record B | **Succeeds** | Defeated — AAD binds `record_id` (Part II §4) |
| Serve an old revision | **Succeeds** | Defeated — AAD binds `revision`, monotonic signed manifest (Part IV) |
| Silently drop a record | **Succeeds** | Defeated — signed Merkle manifest enumerates every live object; tombstones are positive assertions (Part IV §2) |
| Show two devices different histories | **Succeeds** | Detected — cross-device head attestations (Part IV §4) |
| Truncate or reorder a document | **Often succeeds** | Defeated — STREAM final flag and chunk counter in nonce *and* AAD (Part II §6) |
| Inject a rogue device | **Often succeeds** | Defeated — the roster is inside the signed manifest; new devices need an SAS-verified approval (Part III §4) |
| Fingerprint documents by size | **Succeeds** | Mitigated — Padmé padding (Part II §7) |
| Read filenames | **Usually succeeds** | Defeated — all file metadata inside the encrypted header (Part VII §2) |
| Recover plaintext from a temp file | **Usually succeeds** | Addressed — in-app viewing over `snsvault://` with no disk write; external-open is explicit, tracked and reaped (Part VII §3) |
| Extract keys from the JS heap | **Succeeds in Electron apps** | Defeated — keys never leave Rust (Part VIII §1) |
| Silently exfiltrate the whole vault from an unlocked endpoint | **Succeeds** | Reduced — guarded items need a per-item approval on a separate device (Part IX) |
| Downgrade the KDF | **Often succeeds** | Defeated — KDF params bound into the wrapped-VEK AAD, plus a client-side floor (Part II §3) |

---

## The rules, in one place

1. Never transmit the master passphrase to the server.
2. Never store the master passphrase, anywhere.
3. Never store the VEK unwrapped, anywhere.
4. Never decrypt a vault on the server.
5. Never invent or compose cryptographic primitives.
6. Never encrypt without AAD.
7. Never reuse a nonce with a key.
8. Never build AAD from values the untrusted party supplied.
9. Never return plaintext before tag verification.
10. Never let key material into the JS heap.
11. Never accept a sync response that fails any verification check.
12. Never treat an integrity failure as a network error.
13. Never write a decrypted document to disk outside the tracked, reaped, explicitly-consented path.
14. Never gate a secret with a prompt that does not participate in its decryption, and never describe such a prompt as protection against malware.
15. Never log a secret.
16. Never expose PostgreSQL publicly.
17. Never allow an administrator to read plaintext.
18. Never treat account authentication as equivalent to vault decryption.
19. Never copy production vault data into development.
20. Never trust a client-supplied authorization decision.
21. Never lower Argon2id parameters.
22. Never make a security-sensitive feature convenient at the expense of the threat model.
23. Never ship a claim that no test can prove.

---

## Honest limitations

Stated here, in the UI, and in the marketing — not only in an appendix.

- Malware on an unlocked endpoint defeats standard-tier items. Guarded items reduce this to one visible approval per secret; they do not eliminate it.
- Losing both the master passphrase and the recovery key means the data is gone. There is no operator path.
- Losing every guardian makes guarded items unreadable unless the recovery key is used to downgrade them.
- A revoked device keeps whatever it already read. Rotation stops future reads; it does not recall past ones.
- The operator can see activity metadata — object counts, padded sizes, sync timing — even though it cannot see content.
- A single-device vault cannot detect a fork. Enrol a second device.
- Documents are not scanned for malware, because the server has no plaintext to scan.
- External-open writes a decrypted copy to disk for as long as the file is open.
- Full-disk encryption is a deployment requirement, not an optional extra.
- Storing a TOTP seed beside its password collapses two factors into one. The product says so and defaults such records to guarded tier.

---



<div style="page-break-after: always"></div>

# Part I. Threat Model

---

### 1. What SNS Vault is

A local-first, zero-knowledge vault for **passwords and documents**. The client performs all key derivation, encryption and decryption. The server authenticates accounts, manages devices, stores and transports ciphertext, and records security events.

**The decisive property:** the server stores and transports encrypted material but never possesses the secret that turns that material into the user's passwords or documents.

---

### 2. Assets, ranked

| # | Asset | Impact if disclosed |
|---|---|---|
| 1 | Master passphrase | Total vault compromise, all devices, all history, all backups |
| 2 | VEK | Total vault compromise |
| 3 | Recovery key | Total vault compromise (it wraps the VEK) |
| 4 | Plaintext document contents | Direct disclosure; for legal/client documents, potentially privilege-destroying |
| 5 | Plaintext credentials | Account takeover at third parties |
| 6 | Device private keys | Ability to write to the vault and mount fork attacks |
| 7 | Vault structure metadata (titles, URLs, filenames, folder names, tags) | Behavioural profiling, target identification |
| 8 | Size and timing metadata (object sizes, record counts, sync times) | Fingerprinting, activity inference |
| 9 | Account identity and device inventory | Correlation, targeting |

Assets 7 and 8 are where most "zero-knowledge" products quietly fail. SNS Vault encrypts all of asset 7 (see **Part II** §6 and **Part VI**) and pads against asset 8.

---

### 3. Trust boundaries

| Component | May hold plaintext? | Responsibility |
|---|---|---|
| Rust vault core (`vault_core`) | **Yes** — the only place | Key derivation, all AEAD, decrypted index, key lifetime |
| Client UI (JS/TS in webview) | Only individual fields currently rendered | Presentation. Never holds keys, never holds the full vault |
| OS secure storage | Device private key, unlock-backoff state | Platform-protected key storage |
| API server | **No** | Account auth, device roster transport, ciphertext sync, audit |
| PostgreSQL | **No** | Ciphertext and sync metadata |
| Object storage (S3-compatible) | **No** | Encrypted document bodies |
| Administrator | **No** | Infrastructure and account state only |
| Backup destination | **No** | Encrypted backup containers |
| Third-party services | **No** | Never receives vault-derived data |

---

### 4. Adversaries

| Adversary | Capability assumed | Motivation |
|---|---|---|
| **A1 — Database thief** | Full offline copy of PostgreSQL + object storage | Bulk credential harvesting |
| **A2 — Passive server compromise** | Reads everything the server sees, in real time | Targeted surveillance |
| **A3 — Active malicious server** | Can modify, withhold, reorder, replay and substitute anything it stores or serves; can lie to one device and not another | Targeted attack; the hardest adversary this design defends against |
| **A4 — Malicious administrator** | Full infrastructure access, no client access | Insider access to a specific user's data |
| **A5 — Network attacker** | On-path, can drop/delay; cannot break TLS | Interception, downgrade |
| **A6 — Device thief** | Physical possession of a locked device | Opportunistic access |
| **A7 — Malware on an unlocked endpoint** | Code execution as the user while the vault is unlocked | Total local compromise |
| **A8 — Supply-chain attacker** | Can publish a malicious dependency or a malicious update | Mass compromise via the client |
| **A9 — Compelled disclosure** | Legal process served on the operator | Access to stored user data |
| **A10 — Shoulder/ambient** | Screen capture, clipboard monitors, OS clipboard history/cloud sync | Opportunistic credential capture |

#### Explicit positions

- **A3 is the design target.** Zero-knowledge storage alone does not stop an active server; it needs the signed manifest and AAD binding of **Part IV** and **Part II** §4.
- **A7 is out of scope and unwinnable.** Malware running as the user with the vault unlocked sees what the user sees. The design goal against A7 is to *minimize the plaintext window*, not to eliminate the exposure. This is stated in the product UI, not buried here.
- **A8 is in scope.** A malicious update defeats every other control by exfiltrating keys from the client, so release signing is a first-class part of the security model, not a build-process detail (**Part X**).
- **A9 is addressed by architecture, not by policy.** The operator cannot produce plaintext because the operator does not have it. What the operator *can* produce is enumerated in **Part XV**.

---

### 5. Threat → control matrix

| # | Threat | Adversary | Control | Verified by |
|---|---|---|---|---|
| T-01 | Bulk credential theft from a DB dump | A1 | Client-side AEAD; no plaintext column exists | AT-01, AT-02 |
| T-02 | Master password recovered from server data | A1, A2 | Password never transmitted; Argon2id; no server verifier | AT-03, AT-04 |
| T-03 | Offline brute force of `wrapped_vek` | A1 | Argon2id 256 MiB/t=3; ≥60-bit passphrase policy | AT-05 |
| T-04 | KDF parameter downgrade by the server | A3 | KDF params bound into the wrapped-VEK AAD; client-side floor | AT-06 |
| T-05 | Ciphertext tampering | A3 | AEAD tag verification before plaintext exposure | AT-07 |
| T-06 | **Ciphertext substitution between records** | A3 | AAD binds `record_id` | AT-08 |
| T-07 | **Revision rollback** | A3 | AAD binds `revision`; monotonic signed manifest counter | AT-09 |
| T-08 | **Record withholding / silent deletion** | A3 | Signed Merkle manifest enumerates every live record | AT-10 |
| T-09 | **Fork / split-view attack** (different truth to different devices) | A3 | Cross-device manifest-head attestation gossip | AT-11 |
| T-10 | **File truncation** | A3 | STREAM final-chunk flag in nonce and AAD | AT-12 |
| T-11 | **File chunk reordering** | A3 | Chunk counter in nonce and AAD | AT-13 |
| T-12 | **Rogue device injection by the server** | A3, A4 | Device roster lives inside the signed manifest; new devices require an SAS-verified approval from an existing device | AT-14 |
| T-13 | Filename / document metadata disclosure | A1–A4 | All file metadata inside the encrypted header | AT-15 |
| T-14 | Document size fingerprinting | A1–A4 | Padmé padding of plaintext before chunking | AT-16 |
| T-15 | **Decrypted document left on disk** | A6, A7 | In-app viewers over an in-memory `snsvault://` protocol; external-open is explicit, tracked and reaped | AT-17 |
| T-16 | Network interception, downgrade | A5 | TLS 1.3, HSTS preload, certificate pinning for the update channel | AT-18 |
| T-17 | Account takeover | A5, A9 | WebAuthn/passkeys; account auth is not vault access | AT-19 |
| T-18 | Stolen locked device | A6 | Auto-lock; OS secure storage; local unlock backoff; FDE required | AT-20 |
| T-19 | Revoked device continues syncing | A3 | Roster removal inside the signed manifest + server-side denial | AT-21 |
| T-20 | Revoked device retains what it already read | A6, A7 | **Not preventable.** Mandatory VEK rotation + explicit credential-rotation guidance | AT-22 (UI test) |
| T-21 | Clipboard leakage via OS history / cloud clipboard | A10 | Platform exclusion flags; timed clear; clear on lock | AT-23 |
| T-22 | Keys recoverable from a crash dump, swap or hibernation file | A6, A7 | Keys confined to Rust; `mlock`; core dumps disabled; FDE as a deployment requirement | AT-24 |
| T-23 | Keys leaked via the JS heap | A7 | Key material never crosses the FFI boundary | AT-25 |
| T-24 | Malicious dependency | A8 | Lockfiles, pinning, scanning, SBOM, review of high-risk deps | AT-26 |
| T-25 | Malicious update | A8 | Signed releases, signature verified before install, pinned update channel, documented revocation | AT-27 |
| T-26 | Web app injection (XSS/CSRF/SQLi/SSRF/IDOR) | A2, A5 | CSP, parameterized queries, schema validation, per-object authorization | AT-28 |
| T-27 | Administrator reads a vault | A4 | No decryption path exists server-side; audited admin actions | AT-29 |
| T-28 | Compelled disclosure of plaintext | A9 | Operator has no plaintext; data map documents exactly what exists | AT-30 |
| T-29 | Recovery mechanism used as a backdoor | A2, A4, A9 | Recovery key is client-generated, never transmitted, never emailed; unwrapping is local-only | AT-31 |
| T-30 | Backup theft | A1, A6 | Backups are encrypted containers only; plaintext export is opt-in with a hard confirmation | AT-32 |
| T-31 | Ransomware on the client | A7 | Versioned backups, at least one offline generation | AT-33 |
| T-32 | Autofill phishing (Phase 6) | A5 | eTLD+1 origin matching via the Public Suffix List; no substring matching; user gesture required | AT-34 |
| T-33 | **Bulk exfiltration by malware on an unlocked endpoint** | A7 | **Guarded items** — the item key requires a guardian device's participation, so the VEK alone is insufficient | AT-55, AT-56 |
| T-34 | Approval fatigue defeats the guardian prompt | A7 | Number matching, per-item prompts, burst lockout, no "approve all" | AT-59, AT-60 |
| T-35 | Server forges or replays a guardian approval | A3 | Requests and responses sealed and device-signed, verified against the signed-manifest roster; single-use, 60 s expiry; item ratcheted after each reveal | AT-56, AT-57 |
| T-36 | TOTP seed stored beside the password collapses two factors into one | A1, A7 | Seeds default to guarded tier; separate-device storage offered; the trade-off stated plainly in the UI | AT-55 |

Bold rows are attacks that the original v1.0 specification did not address.

**On T-33.** **Part I** §4 states that A7 is unwinnable, and for standard-tier items it is. Guarded items (**Part IX**) do not overturn that — malware still sees any item the user opens while it is running. What they change is the *scale*: silent bulk theft of an entire vault becomes an attack requiring one visible, attributable human approval per secret. That is a meaningful reduction, and it is the only honest claim available against A7.

---

### 6. Residual risk — accepted and documented

| Risk | Why accepted | Mitigation offered to the user |
|---|---|---|
| Malware on an unlocked endpoint sees everything | Unwinnable at the application layer | Short auto-lock, lock on sleep, endpoint-security guidance |
| Offline brute force of `wrapped_vek` is possible | Inherent to offline-capable zero knowledge | High Argon2id cost, enforced passphrase entropy |
| Losing both the master passphrase and the recovery key is unrecoverable | The alternative is a backdoor | Forced acknowledgement at onboarding; recovery-key verification step |
| The server can deny service | Availability is not a confidentiality property | Full offline operation; local-first data |
| The server learns record counts, approximate sizes, sync timing, device count | Eliminating this needs PIR or constant-rate cover traffic | Padding applied; the remaining leakage is enumerated in **Part VI** |
| A revoked device keeps the plaintext it already held | Physics | Mandatory VEK rotation plus a credential-rotation checklist |
| Local search requires the full vault in memory when unlocked | Alternative is server-side searchable encryption, which leaks more | Index held in Rust, zeroized on lock |

---

### 7. Review triggers

This threat model MUST be re-reviewed when any of the following happens:

- Sharing between users is introduced.
- Emergency access is introduced.
- A browser extension or autofill is introduced.
- Server-side search of any kind is proposed.
- The recovery protocol changes.
- A new AEAD context tag is allocated.
- A new platform target is added.
- Any dependency in the cryptographic path is replaced.



<div style="page-break-after: always"></div>

# Part II. Cryptographic Specification

---

This document is normative. Where it conflicts with any other SNS Vault document, this one wins.

---

### 1. Primitive selection

| Purpose | Primitive | Parameters |
|---|---|---|
| Password KDF | Argon2id | see §3 |
| Key derivation (non-password) | HKDF-SHA-256 | RFC 5869 |
| Authenticated encryption | XChaCha20-Poly1305 | 32-byte key, 24-byte nonce, 16-byte tag |
| File stream encryption | XChaCha20-Poly1305 in STREAM mode | see §6 |
| Signatures | Ed25519 | RFC 8032 |
| Hashing / Merkle | BLAKE3-256 | tree mode for Merkle |
| Random | OS CSPRNG | `getrandom(2)` / `BCryptGenRandom` / `SecRandomCopyBytes` |

**XChaCha20-Poly1305 is chosen over AES-256-GCM** because its 192-bit nonce makes random nonce generation collision-safe with no counter state. AES-256-GCM's 96-bit nonce requires stateful counters, and a counter reset after a restore-from-backup is a realistic catastrophic failure mode for a syncing vault. Hardware AES is not a bottleneck for this workload.

Implementations MUST come from a reviewed library: `libsodium` (via `dryoc`/`sodiumoxide`) or the RustCrypto `chacha20poly1305`, `argon2`, `ed25519-dalek`, `hkdf`, `blake3` crates. No hand-rolled primitives. No algorithm composition beyond what is specified here.

---

### 2. Key hierarchy

```
 master passphrase ──┐
                     ├─ Argon2id(salt_kdf, params) ─► MK   (Master Key, 32B, never leaves the Rust core)
                     │
                     └─ HKDF(MK, "sns_vault/v1/kek")      ─► KEK
                        (no server-side password proof — see §11)

 VEK  (32B CSPRNG)  ── wrapped under KEK ────────────────► wrapped_vek           (server-stored)
                    ── wrapped under RecoveryKEK ────────► wrapped_vek_recovery  (server-stored)

 VEK ─┬─ HKDF(VEK, "sns_vault/v1/record")    ─► RecordKey     (record payload AEAD)
      ├─ HKDF(VEK, "sns_vault/v1/filekek")   ─► FileKEK       (wraps per-file content keys)
      ├─ HKDF(VEK, "sns_vault/v1/index")     ─► IndexKey      (encrypted local search index)
      ├─ HKDF(VEK, "sns_vault/v1/meta")      ─► MetaKey       (folder/tag names, file metadata)
      └─ HKDF(VEK, "sns_vault/v1/manifest")  ─► VaultSigSeed  ─► Ed25519 VaultSigningKey

 per file: FCK (32B CSPRNG) ── wrapped under FileKEK ────► wrapped_fck (in the file header)
```

#### Invariants

1. The VEK is **randomly generated**, never derived from the master password. Changing the master password re-wraps the VEK; it does not re-encrypt records.
2. All subkeys are derived, never stored. Only the VEK and per-file FCKs are stored, and always wrapped.
3. `MK`, `KEK`, `VEK`, every subkey and every FCK exist **only inside the Rust core** (`desktop/src-tauri/vault_core`). They are never passed to JavaScript, never serialized, never logged. See **Part VIII**.
4. The server never receives: the master passphrase, MK, KEK, VEK, any subkey, any FCK, the recovery key, or any plaintext.

#### HKDF usage

```
subkey = HKDF-Expand(
            PRK  = HKDF-Extract(salt = vault_id, IKM = parent_key),
            info = ASCII(label) || 0x00 || u16_be(key_generation),
            L    = 32)
```

`key_generation` is bound into every derivation, so a VEK rotation (§8) yields an entirely disjoint subkey set.

---

### 3. Argon2id parameters — pinned

Parameters are stored per vault in `vaults.kdf_*` and are not secret. They are bound into the wrapped-VEK AAD (§4) so a malicious server cannot downgrade them.

| Profile | memory | iterations (t) | parallelism (p) | output |
|---|---|---|---|---|
| `desktop-2026` (default) | 256 MiB | 3 | 4 | 32 B |
| `mobile-2026` | 64 MiB | 4 | 2 | 32 B |
| **Absolute floor (reject below)** | **64 MiB** | **3** | **1** | 32 B |

- `salt_kdf`: 16 bytes CSPRNG, unique per vault.
- The client MUST refuse to unlock a vault whose stored parameters fall below the floor, and MUST offer immediate re-derivation at current parameters.
- On every successful unlock, if the stored params are below the current default profile, the client re-derives at the default profile and re-wraps the VEK. Transparent upgrade, no server involvement.
- Parameters may be raised (never lowered) by measurement on the target device. A raise is a config change, not a format change.
- A fast hash (SHA-2, SHA-3, BLAKE) MUST NOT be used as the password KDF.

#### Master passphrase policy

- Minimum 12 characters, with a zxcvbn-style strength estimate shown and a hard reject below ~60 bits estimated entropy.
- Diceware passphrase generation (6+ words) is offered and recommended during onboarding.
- No maximum length, no composition rules, no truncation. NFKC-normalized before KDF input.

---

### 4. Associated Data (AAD) — mandatory

**Every AEAD operation in SNS Vault binds associated data.** This closes the ciphertext-substitution and revision-rollback attacks that authenticated encryption alone does not prevent: without AAD, a malicious server can swap record A's ciphertext into record B's slot, or serve revision 3 in place of revision 9, and every integrity check still passes.

AAD is a **fixed-width canonical binary encoding**. No JSON, no text, no variable-length fields, no ambiguity.

```
AAD = "SNSV"                    // 4 bytes, magic
    || u16_be(format_version)   // 2
    || u8(context_tag)          // 1
    || vault_id                 // 16 bytes (UUIDv7, raw)
    || object_id                // 16 bytes (UUIDv7, raw)
    || u64_be(revision)         // 8
    || u16_be(key_generation)   // 2
    || context_extra            // fixed width per context_tag, see below
```

| `context_tag` | Context | `object_id` | `revision` | `context_extra` |
|---|---|---|---|---|
| `0x01` | Vault record payload | record_id | record revision | (empty) |
| `0x02` | Wrapped VEK (under KEK) | vault_id | key_generation | `u32_be(kdf_mem_kib)`, `u32_be(kdf_iters)`, `u8(kdf_par)`, `u8(kdf_alg_id)` |
| `0x03` | File chunk | file_id | file revision | `u32_be(chunk_index)`, `u8(is_final)` |
| `0x04` | File header / metadata | file_id | file revision | (empty) |
| `0x05` | Signed manifest envelope | vault_id | manifest_counter | (empty) |
| `0x06` | Backup container | backup_id | backup_format_version | (empty) |
| `0x07` | Wrapped VEK (under RecoveryKEK) | vault_id | key_generation | (empty) |
| `0x08` | Encrypted search index shard | shard_id | index revision | (empty) |
| `0x09` | Wrapped FCK (under FileKEK) | file_id | key_generation | (empty) |
| `0x0A` | Encrypted metadata (folder/tag names) | object_id | revision | (empty) |
| `0x0B` | Wrapped item key (guarded item, **Part IX**) | item_id | item revision | `guardian_key_id` (16 bytes) |

Tag values are permanently reserved. Reusing a value for a different meaning is a format break requiring a `format_version` bump.

Decryption MUST reconstruct the AAD from the **expected** context — what the client asked for — never from values supplied alongside the ciphertext. A record fetched as `record_id = X, revision = 9` is decrypted with an AAD built from `X` and `9`; if the server returned a different record or an older revision, authentication fails.

---

### 5. Record encryption

```
plaintext_record  = canonical_cbor(record_fields)     // deterministic CBOR, RFC 8949 §4.2.1
padded            = pad(plaintext_record)             // §7
nonce             = 24 bytes CSPRNG, fresh per operation
ciphertext, tag   = XChaCha20Poly1305_Encrypt(RecordKey, nonce, padded, AAD(0x01, ...))
```

Wire format `sns-record/1` — canonical CBOR map with integer keys:

| key | field | type |
|---|---|---|
| 0 | `format_version` | uint |
| 1 | `record_id` | bytes (16, UUIDv7) |
| 2 | `revision` | uint |
| 3 | `key_generation` | uint |
| 4 | `cipher_id` | uint (`1` = XChaCha20-Poly1305) |
| 5 | `nonce` | bytes (24) |
| 6 | `ciphertext_and_tag` | bytes |

Serialization MUST be canonical (deterministic map ordering, definite lengths, shortest-form integers) so a record hashes identically on every device — the manifest Merkle tree depends on it.

- A fresh nonce for every encryption operation. Never reuse a nonce with a key, under any circumstance.
- Authentication MUST be verified before any plaintext byte reaches any consumer. Streaming decrypt-then-verify is forbidden for records.
- `format_version` and `cipher_id` are separate so an algorithm migration and a structural migration are independent.

---

### 6. File and document encryption — STREAM

Documents are encrypted with **STREAM** (Hoang–Reyhanitabar–Rogaway–Shrimpton), the construction used by `age` and Tink. Single-shot AEAD over a whole file is forbidden: it requires the entire file in memory, cannot be resumed, and cannot be range-read.

```
chunk_size    = 1 MiB plaintext (1048576 bytes); the final chunk may be shorter (possibly empty)
nonce_prefix  = 19 bytes CSPRNG, unique per file revision
nonce(i)      = nonce_prefix || u32_be(i) || u8(is_final ? 0x01 : 0x00)      // 24 bytes total
ct_i, tag_i   = XChaCha20Poly1305_Encrypt(FCK, nonce(i), pt_i,
                                          AAD(0x03, file_id, revision, i, is_final))
```

The final-chunk flag lives in **both** the nonce and the AAD. Truncation therefore becomes a decryption failure rather than a silent short read. The chunk counter in the nonce makes reordering a decryption failure.

#### File header `sns-file/1`

Stored as the object's leading bytes; the metadata blob inside it is separately encrypted under `AAD(0x04)`.

| key | field | notes |
|---|---|---|
| 0 | `format_version` | |
| 1 | `file_id` | 16 bytes |
| 2 | `revision` | |
| 3 | `key_generation` | |
| 4 | `wrapped_fck` | XChaCha20-Poly1305 under FileKEK, `AAD(0x09)` |
| 5 | `nonce_prefix` | 19 bytes |
| 6 | `chunk_size` | 1048576 |
| 7 | `chunk_count` | |
| 8 | `encrypted_metadata` | `AAD(0x04)` |
| 9 | `body_hash` | BLAKE3-256 of the ciphertext body |

`encrypted_metadata` plaintext (canonical CBOR): `filename`, `mime_type`, `true_byte_length`, `created_at`, `modified_at`, `sha256_of_plaintext`, `page_count`, `thumbnail_ref`, `tags`, `folder_id`. **None of this is ever visible to the server.**

- Maximum file size in v1: **2 GiB**, enforced on both client and server.
- Encryption and decryption stream with bounded memory: at most two chunks resident.
- Uploads are resumable and idempotent, keyed by `(file_id, revision, chunk_index, blake3(chunk_ciphertext))`.
- A per-file random FCK (rather than the VEK directly) is what makes re-keying, future per-file sharing, and selective rotation possible without touching the vault key.

---

### 7. Padding — defeating size metadata

Ciphertext length leaks plaintext length. For a document vault this is a real identification channel: a 2,847,113-byte PDF is close to unique.

**Algorithm: Padmé** (Nikitin et al., PETS 2019) — bounded ~12% overhead, leaks O(log log n) bits of length.

```
pad_to_padme(L):
    E = floor(log2(L))
    S = floor(log2(E)) + 1
    z = E - S
    m = 1 << z
    return ceil(L / m) * m
```

Applied as:

- **Records** — pad to a 256-byte multiple up to 4 KiB; above 4 KiB use Padmé.
- **Files** — pad the *plaintext* to Padmé before chunking. The true length lives in the encrypted header (`true_byte_length`), so padding is invisible to the user.
- Padding bytes are zero. The padding length is recoverable only from decrypted metadata, never from the wire.

Framing: `padded = plaintext || 0x00 * k`, with the true length carried in the encrypted header, never as a plaintext prefix.

---

### 8. Key rotation and migration

`vaults.key_generation` (u16) increments on every VEK rotation. Every AAD binds it; every subkey derivation binds it.

#### Master password change — cheap

Re-derive `MK' → KEK'`, re-wrap the VEK, upload the new `wrapped_vek` with the new `salt_kdf` and params. `key_generation` does **not** change. No records are touched. The old `wrapped_vek` is deleted server-side and the client verifies the deletion.

#### VEK rotation — expensive, and mandatory in these cases

Triggered by: (a) revocation of a lost or compromised device, (b) any use of the recovery key, (c) a cryptographic format migration that requires it, (d) explicit user request.

```
1. Generate VEK' (CSPRNG); key_generation' = key_generation + 1
2. Derive the full subkey set under VEK'
3. Re-encrypt every record under RecordKey'   (resumable, batched, progress-reported)
4. Re-wrap every FCK under FileKEK'           (header rewrite only — file bodies are NOT re-encrypted;
                                               the FCK is what changes protection)
5. Rebuild and sign the manifest under VaultSigningKey'
6. Atomic cutover: publish the new manifest. The new key_generation goes live only once the signed
   manifest referencing it passes the client's own verification (#part-iv-synchronization-and-integrity)
7. Wipe wrapped_vek and wrapped_vek_recovery of the old generation; verify server-side deletion
8. Emit an audit event; notify every device in the roster
```

Step 4 is the reason for per-file content keys: rotating a vault holding 40 GB of documents rewrites roughly 40 KB of headers, not 40 GB of ciphertext.

#### What rotation does NOT do — state this in the UI

Rotating the VEK does not un-read anything an attacker already decrypted. If a device was compromised while unlocked, **the stored credentials themselves are compromised** and must be changed at their respective services. The client MUST say this explicitly during the revoke-and-rotate flow, and SHOULD offer a checklist of affected records.

#### Format migration

- Both `format_version = N` and `N+1` are readable during a migration window.
- Writes use `N+1` immediately; a background sweep rewrites `N` records lazily.
- A version gate closes the window: after the gate, `N` is read-only-with-warning, then rejected.
- Migration paths are tested against stored fixtures of every historical format version — see **Part XIV**.
- Old backups remain in their original format. Rotation is **not** retroactive to backups; the client MUST prompt the user to create a fresh backup and destroy old ones after any rotation.

---

### 9. Randomness

All salts, keys, nonces, nonce prefixes, recovery keys, device key seeds, generated passwords and UUIDs come from the OS CSPRNG. No userspace PRNG, no `Math.random()`, no seeded generator, no `rand::thread_rng` for key material without an OS-backed source.

Startup self-test: draw 32 bytes twice, assert non-equal and non-zero, fail closed on error. A CSPRNG failure MUST abort the operation — never fall back.

---

### 10. Password and passphrase generator

- Characters are drawn with **rejection sampling** over the allowed alphabet. Modulo reduction is forbidden; it biases the distribution.
- Passphrases use the EFF long wordlist (7776 words) with unbiased index selection, minimum 6 words, entropy displayed.
- Configurable length and character classes. "Must include" constraints are implemented by generate-and-retry, never by positional substitution (which destroys entropy).
- Generated values stay inside the Rust core. They are never written to disk and never enter the JS heap until explicitly saved into the vault.

---

### 11. Deliberate decisions and their costs

| Decision | Benefit | Accepted cost |
|---|---|---|
| No server-side password verifier (no augmented PAKE, no auth-hash) | The server holds nothing brute-forceable against the master password beyond `wrapped_vek`; unlock works fully offline | The server cannot rate-limit master-password guessing. Mitigated by Argon2id cost, local backoff (**Part VIII**), and rate-limited, audited retrieval of `wrapped_vek` |
| Local-only unlock | True offline operation | An attacker holding a copy of `wrapped_vek` can grind offline. Inherent to any offline-capable zero-knowledge vault; the defence is Argon2id cost plus passphrase entropy |
| Per-file content keys | Cheap rotation, future sharing | One extra wrap per file |
| Padmé padding | Kills size fingerprinting | ~12% storage overhead |
| Local-only search | No searchable-encryption leakage | The full vault must be downloaded and decrypted; scales to ~10^5 records, not 10^7 |
| No server-side malware scanning | The server never sees plaintext | Malware inside stored documents is not detected server-side; client-side checks only |

---

### 12. Forbidden

- Inventing or composing cryptographic primitives.
- Encrypting without AAD.
- Reusing a nonce with a key.
- Returning plaintext before tag verification.
- Deriving the VEK from the master password.
- Storing any key unwrapped, anywhere, at rest.
- Letting key material into the JS heap.
- Using a non-CSPRNG for any value in this document.
- Lowering Argon2id parameters.
- Building AAD from values supplied by the untrusted party instead of from expected local context.



<div style="page-break-after: always"></div>

# Part III. Authentication, Device Identity and Approval

---

### 1. The separation rule

**Account authentication and vault unlocking are independent security operations.**

- Account authentication (passkey) proves *who is talking to the server*. It grants the ability to fetch ciphertext and to sync.
- Vault unlocking (master passphrase → Argon2id → KEK → unwrap VEK) proves *possession of the vault secret*. It happens entirely on the client.

A successful passkey authentication MUST NOT unlock the vault, reveal any key, or cause any plaintext to exist. A stolen session cookie yields ciphertext and nothing else.

---

### 2. Account authentication

#### Primary: WebAuthn / passkeys

- Registration and assertion per W3C WebAuthn Level 3.
- `userVerification: "required"`.
- Attestation: `none` by default; `direct` optionally for organization deployments that enforce authenticator policy.
- `residentKey: "required"` (discoverable credentials) so no username enumeration surface is needed.
- Sign counter checked and stored; a counter regression raises a security event and forces re-verification.
- Multiple authenticators per account are required — the UI MUST NOT allow a single-authenticator account to leave onboarding without either a second authenticator or an explicit acknowledgement.

#### Secondary: account identity key (passphrase-derived)

A passkey is bound to one device's authenticator. Two situations defeat it, and both are ordinary
rather than exotic: a browser that stores nothing (so no credential can be kept), and a user at a
machine that is not theirs. An account whose only durable copy lives on the server has to be
reachable in both.

The second credential is an Ed25519 key derived from the master passphrase:

```text
salt        = 16 bytes, issued by the server per account, returned to anyone who asks for the name
MK_auth     = Argon2id(NFKC(passphrase), salt, params)      params stored with the account
seed        = HKDF-SHA-256(context = "sns_vault/v1/account-identity", IKM = MK_auth).expand("ed25519", 32)
signing key = Ed25519(seed)
```

The server stores the **public** key, the salt and the parameters. Nothing is stored on the device.

Requirements:

- The signed message MUST bind the ceremony and the account, not only the challenge:

  ```text
  message = "sns_vault/v1/account-auth" || 0x00 || u8(purpose) || u8(len(label)) || label || challenge
  ```

  `purpose` is 1 for registration and 2 for sign-in. A signature is therefore valid for exactly one
  ceremony on exactly one account.
- The auth salt MUST be a distinct value from the vault header's salt, **and** the HKDF context MUST
  differ from every label in the vault key hierarchy. Either alone would separate the account key
  from the vault key; both are required so that neither can be weakened in isolation.
- The passphrase policy of §Part II applies unchanged. There MUST NOT be a weaker path to an account
  than to its contents.
- Account names are case-folded to one canonical form before storage or lookup, and drawn from a
  narrow alphabet, so one account cannot be reached by two spellings.
- A request for the salt of a name that has no account MUST return a **stable decoy** derived from a
  server-held key. A decoy that varies between requests identifies itself as one.
- Every failure — unknown name, wrong passphrase, wrong account — MUST return an identical response.
- Attempts are rate-limited per account name as well as per source address.

**The weakness, which MUST be stated in the interface where the choice is made:** an attacker holding
the database can guess passphrases offline against the stored public key. Argon2id makes each guess
expensive; a weak passphrase is nonetheless the whole of the protection. A passkey has no equivalent
exposure and remains the recommended credential wherever the device offers one.

---

#### Sessions

- Opaque server-side session identifiers. **No JWTs carrying authorization state, and never any vault-derived material in a token.**
- Cookies: `Secure`, `HttpOnly`, `SameSite=Lax` (`Strict` for state-changing endpoints), `__Host-` prefix, no `Domain` attribute.
  - A browser **refuses to store** a `__Host-` cookie that is not `Secure`. The prefix and the
    `Secure` attribute are therefore one decision, never two: a build MUST fail at startup if it
    would set a `__Host-` cookie it cannot mark `Secure`. Development over plain HTTP uses an
    unprefixed name and is not production.
- Session rotation on: authentication, privilege change, device registration, device revocation, recovery.
- Idle timeout 30 minutes; absolute lifetime 14 days; both server-enforced.
- Session binding to a device identifier; a session presented from a device not in the roster is rejected and audited.
- Global "sign out everywhere" that invalidates all sessions server-side.

#### Rate limiting

| Endpoint class | Limit |
|---|---|
| Passkey assertion | 10 / 5 min / account, 60 / 5 min / IP |
| Account-key ceremony | 10 / 5 min / account name, 30 / 5 min / IP |
| `GET wrapped_vek` | 20 / hour / account, with an audit event on every fetch |
| `GET wrapped_vek_recovery` | 5 / day / account, audit event + push notification to all devices |
| Device registration | 5 / hour / account |
| Sync | token bucket, generous, per device |

Rate-limit state is server-side and per account, not per IP alone.

---

### 3. Device identity

Each device holds an Ed25519 key pair generated locally, at first run.

| Platform | Private key storage |
|---|---|
| Windows | CNG key in the platform KSP, non-exportable where TPM is present; DPAPI-protected blob otherwise |
| macOS | Keychain with Secure Enclave where available, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` |
| iOS | Secure Enclave, `.biometryCurrentSet` where the user opts in |
| Android | Keystore, StrongBox where available, `setUserAuthenticationRequired` where the user opts in |
| Linux | `libsecret` / kernel keyring; TPM 2.0 where present |

Rules:

- The private key is non-exportable wherever the platform supports it. The application MUST NOT implement a key export path.
- Only the public key, a user-chosen device name, and the platform string are sent to the server.
- The device key signs: sync writes, manifest-head attestations, and device-approval assertions.
- Loss of the device key is recoverable by re-enrolling the device; it is not a vault secret.

---

### 4. Device approval ceremony

#### The problem

Account authentication alone does not stop a malicious server (A3) from inserting a device of its own into the roster. That device could not read existing ciphertext — it has no VEK — but it could publish writes and mount fork attacks. So the roster must be authenticated by the user, not by the server.

#### The design

**The device roster lives inside the signed vault manifest** (**Part IV**). The server transports it; only a device holding the VaultSigningKey can alter it, and the VaultSigningKey is derived from the VEK. The server can therefore refuse to serve a roster, but it cannot forge one.

#### Enrolment flow — device B joining an account that already has device A

```
1. B generates its device key pair in platform storage.
2. B authenticates the account with a passkey.
3. B posts to the server: pubkey_B, device_name, platform, and a random session_nonce.
4. A polls (or is pushed) the pending enrolment and displays device_name/platform.
5. BOTH devices compute and display the Short Authentication String:

       sas_input = sort_lexicographic(pubkey_A, pubkey_B) || session_nonce
       sas       = base10( BLAKE3-256(sas_input)[0..4] mod 1_000_000 )   // 6 digits, zero-padded

6. The user compares the 6 digits on both screens and confirms on A.
7. A appends {pubkey_B, device_name, platform, approved_at, approved_by = pubkey_A} to the device
   roster, rebuilds and re-signs the manifest with VaultSigningKey, and uploads it.
8. B fetches the signed manifest, verifies the signature, finds itself in the roster, and only then
   accepts the wrapped_vek it has already downloaded.
9. The user enters the master passphrase on B, deriving the KEK locally and unwrapping the VEK.
10. Audit event on both devices; push notification to every other device in the roster.
```

Properties:

- The SAS is computed from both public keys, so a server that substitutes its own key produces a mismatched string and the user aborts. 6 decimal digits gives a 10⁻⁶ per-attempt success rate for an active substitution, and the ceremony is not retryable without a fresh `session_nonce` and visible user action.
- Step 8 is the load-bearing one: device B refuses to unlock until it can verify its own presence in a signed roster. Without it, the ceremony would be advisory.
- The server never learns the SAS input beyond the public keys it already has, and never learns the VEK.

#### First device

The first device self-signs the initial roster at vault creation and generates the recovery key. There is no prior device to compare against, which is inherent.

#### All devices lost

Recovery-key path only — see **Part V**. That path forces a VEK rotation and a fresh roster.

---

### 5. Device revocation — and what it does not do

Revocation is two things:

1. **Roster removal** — the revoked public key is removed from the device roster, the manifest is re-signed, and every other device rejects writes signed by that key from the new manifest counter onward.
2. **Server-side denial** — sessions killed, the device identifier blocked from sync endpoints.

**Revocation does not restore confidentiality of anything the revoked device already held.** A device that was ever unlocked had the VEK and the plaintext in memory, and may have persisted a local cache.

Therefore the revoke flow MUST:

- Default to **revoke + rotate VEK**, with rotation opt-out requiring an explicit, explained confirmation.
- Present the plain statement: *"This device may already have copies of your passwords and documents. Rotating the vault key stops it reading new changes. It does not un-share what it already had — change the affected passwords at their websites."*
- Offer a generated checklist of records the device is known to have synced, ordered by sensitivity, with direct links to each service's password-change page where known.
- Emit an audit event and notify all remaining devices.

---

### 6. Local unlock throttling

The server cannot rate-limit master-password guessing (there is no server-side verifier, by design — **Part II** §11). The client therefore enforces it, in Rust.

```
failures  0–2   : no delay
failures  3–5   : 5 s, 15 s, 60 s
failures  6–9   : 5 min each
failures 10+    : 30 min each, and a persistent warning banner
```

- Backoff state (`failure_count`, `next_allowed_at_monotonic`, `boot_epoch_counter`) is persisted in OS secure storage, not in a file the user can trivially edit.
- Anchored to a monotonic clock plus a persisted boot counter, so that restarting the app or rolling the system clock back does not reset the penalty.
- Argon2id at 256 MiB/t=3 already imposes a hardware floor of roughly 0.5–1 s per guess; the backoff is defence in depth against a scripted local attacker, not the primary control.
- Optional, default **off**: wipe the local encrypted cache after N consecutive failures (default 25). Off by default because it converts a nuisance into data loss; when enabled the UI states that server-synced data is unaffected.

---

### 7. Audit events

Recorded server-side, always without secret content:

`auth.success`, `auth.failure`, `auth.counter_regression`, `session.rotated`, `session.revoked_all`, `device.enrolment_requested`, `device.approved`, `device.rejected`, `device.revoked`, `vault.wrapped_vek_fetched`, `vault.recovery_blob_fetched`, `vault.key_rotation_started`, `vault.key_rotation_completed`, `backup.created`, `backup.restored`, `admin.action`.

Each event carries: `user_id`, `device_id` (where known), `event_type`, `created_at`, source IP prefix (truncated to /24 or /48), and a coarse user-agent class. Nothing else.

`vault.recovery_blob_fetched` and `device.approved` additionally trigger an out-of-band push to every registered device.



<div style="page-break-after: always"></div>

# Part IV. Synchronization and Integrity

---

This document defines the defence against an **actively malicious server** (adversary A3). Encryption alone does not provide it: a server that cannot read ciphertext can still withhold it, replay it, reorder it, substitute it, or tell two devices different stories.

---

### 1. The four server attacks that AEAD does not stop

| Attack | What the server does | Control |
|---|---|---|
| **Substitution** | Serves record B's ciphertext when the client asked for record A | AAD binds `record_id` (**Part II** §4) |
| **Rollback** | Serves revision 3 when revision 9 exists | AAD binds `revision`; monotonic manifest counter |
| **Withholding / silent delete** | Omits a record from the sync response and claims it never existed | Signed Merkle manifest enumerates every live record |
| **Fork (split view)** | Shows device A one history and device B another, indefinitely | Cross-device manifest-head attestation |

---

### 2. The signed vault manifest

The manifest is the client's own authenticated statement of what the vault contains. The server stores and transports it and cannot forge it, because signing requires `VaultSigningKey`, which is derived from the VEK.

#### Contents

```
manifest = {
  format_version   : u16,
  vault_id         : 16 bytes,
  manifest_counter : u64,          // strictly monotonic, +1 per published manifest
  key_generation   : u16,
  created_at       : u64,          // client clock, advisory only
  author_device    : 32 bytes,     // Ed25519 public key of the publishing device
  merkle_root      : 32 bytes,     // BLAKE3-256 over the sorted leaf set
  leaf_count       : u32,
  device_roster    : [ { pubkey, name_enc, platform, approved_at, approved_by, revoked_at? } ],
  kdf_params       : { alg, mem_kib, iters, par },
  prev_manifest_hash : 32 bytes,   // BLAKE3-256 of the previous signed manifest envelope
}

signature = Ed25519_Sign(VaultSigningKey, "SNSV-MANIFEST" || canonical_cbor(manifest))
```

`device_roster[].name_enc` is encrypted under `MetaKey` with `AAD(0x0A)` — device names are user data and are not shown to the server.

#### Merkle leaves

One leaf per live object, sorted by `object_id` ascending:

```
leaf = BLAKE3-256( u8(object_kind)          // 0x01 record, 0x02 file
                || object_id (16)
                || u64_be(revision)
                || u8(is_tombstone)
                || content_hash (32) )      // BLAKE3-256 of the stored ciphertext envelope
```

Tombstones are leaves, not absences. A deletion is a positive, signed assertion — this is what makes silent deletion detectable.

The tree is a standard binary Merkle tree over the sorted leaf list, with odd nodes promoted (no duplication — duplication enables second-preimage tricks).

#### Publication

The manifest is re-signed and published on every committed sync write batch. It is small: roughly `48 + 90·devices + 32` bytes plus the Merkle root. Leaves are **not** transmitted; the client reconstructs them from the objects it holds and checks the root.

---

### 3. Client verification — mandatory on every sync

A sync response that fails any check is rejected in full. Partial acceptance is forbidden.

```
V1. Envelope signature verifies under VaultSigningKey (derived from the locally-held VEK).
V2. manifest.vault_id == our vault_id.
V3. manifest.manifest_counter > last_seen_counter   (strictly greater; equal is only valid if
    the entire envelope is byte-identical to the one we stored).
V4. manifest.prev_manifest_hash == BLAKE3(last_seen_envelope), unless this is the first manifest
    or we are resuming from a gap (then walk the chain — see §4).
V5. manifest.key_generation >= our key_generation.
V6. manifest.kdf_params meet the floor in 01_CRYPTO_SPEC.md §3.
V7. author_device is present and non-revoked in manifest.device_roster.
V8. Our own device public key is present and non-revoked in manifest.device_roster.
V9. Recompute the Merkle root from every object we now hold (received + local) and compare to
    manifest.merkle_root.
V10. Every object we held locally as live and non-tombstoned still appears in the manifest, either
     live or as an explicit signed tombstone. A disappearance is an integrity failure, not a delete.
V11. For every received object: decrypt with AAD built from the manifest's (object_id, revision,
     key_generation) — never from fields the server supplied alongside the ciphertext.
```

`last_seen_counter` and `last_seen_envelope_hash` are stored in **OS secure storage**, not in the syncable database — otherwise the server could roll them back along with everything else.

**Web build (Part VIII §9).** A browser has no OS secure storage. The web client keeps the head, the
device identity and the last verified leaf set in a **separate IndexedDB database that sync never
reads or writes**. That places them beyond the server, which is the adversary this part is about; it
does not place them beyond anything else running on the machine, and clearing site data erases them.
When they are absent the next manifest is treated as first contact and the interface MUST say that
rollback detection is degraded, rather than presenting a check it cannot perform.

**Web build: device keys.** Per-device signing keys are derived from the VEK rather than generated on
each device, because a browser cannot hold a key the page cannot reach. A malicious server still
cannot forge an attestation, having no VEK. What is lost is attribution between devices that each
hold the VEK — the roster records enrolment, not authorship. Hardware-backed device keys arrive with
the desktop build.

**First contact.** A device that has never verified this vault is necessarily absent from the signed
roster, because it did not exist when the manifest was signed. V8 is therefore relaxed exactly once,
on a device with no stored head, and the device adds itself to the roster in the manifest it then
publishes. Anyone who can do this already holds the passphrase. A device carrying an explicit
`revoked_at` is refused regardless — revocation is never waved through.

On failure the client:
1. Halts sync, retains local state, enters read-only mode.
2. Shows an unmissable integrity warning naming the failed check.
3. Writes a local, non-syncable incident record.
4. Does **not** auto-retry against the same server endpoint.

This is a hard fail. Integrity failures are not transient network errors and must never be presented as such.

---

### 4. Fork / split-view detection

V1–V11 make a fork the server's only remaining option: keep two consistent chains and never let them meet. Detection requires devices to compare notes through a channel the server cannot silently rewrite.

#### Head attestation

After every successful sync, a device publishes:

```
attestation = { device_pubkey, manifest_counter, envelope_hash, attested_at }
signature   = Ed25519_Sign(DeviceKey, "SNSV-HEAD" || canonical_cbor(attestation))
```

Every device fetches all other devices' attestations on each sync and checks:

```
F1. For any two attestations with the same manifest_counter, envelope_hash must match.
F2. For attestations at differing counters, the lower one's envelope must appear in the
    prev_manifest_hash chain leading to the higher one.
F3. A device's own attestation as returned by the server must match what it published
    (self-echo check — catches the server suppressing our attestation from others).
```

A violation of F1 or F2 is a **proven fork**: two signed, irreconcilable histories. The client fails closed, displays a fork alert, and offers an encrypted-diff export for manual reconciliation.

#### Limits, stated honestly

- A server can withhold attestations from a device that is offline for a long time; the fork is detected on that device's next sync, not before.
- A single-device vault cannot detect a fork. The UI states this when only one device is enrolled and encourages enrolling a second.
- Optional hardening (Phase 5): pin the manifest chain to an external transparency log or have the user check a 6-digit head digest across devices. Not required in v1.

---

### 5. Sync protocol

#### Pull

```
GET /vault/sync?since=<manifest_counter>
→ { manifest_envelope, changed_objects[], attestations[] }
```

The client runs V1–V11, then commits atomically.

#### Push

```
POST /vault/sync
   { manifest_envelope, new_objects[], device_signature }
→ 200 accepted | 409 conflict (counter is stale) | 412 roster rejection
```

- The server enforces `manifest_counter` monotonicity as a **database constraint**, not application logic — this makes accidental rollback impossible and deliberate rollback require DB-level compromise (which the client's own V3/V4 still catch).
- The server verifies `device_signature` against the roster it holds. This is a convenience filter; the client's own verification is what matters.
- Writes are committed in a single transaction with the manifest. A manifest never references an object the server does not hold.

#### Offline operation

- Full create/read/update/delete while offline, against the local encrypted store.
- Local changes are queued as encrypted objects with provisional revisions and a local sequence number.
- On reconnect: fetch, verify, rebase local changes onto the verified head, rebuild the manifest, sign, push.
- The server never needs plaintext to participate. It is an ordering and storage service.

---

### 6. Conflict handling

Revision numbers plus device identifiers. Automatic merging of record contents is forbidden on the server (it has no plaintext) and avoided on the client (it silently corrupts credentials).

```
same record, concurrent edits, incompatible revisions
  → both versions retained locally as encrypted objects
  → the user is shown a field-level diff (rendered in the Rust core, not the JS heap)
  → the user picks per field, or keeps both as separate records
  → resolution is a new revision authored by the resolving device
```

Last-write-wins is used **only** for: `last_used_at`, `use_count`, and folder collapse state — fields where loss is harmless. Every other field conflicts explicitly.

File conflicts never merge. Both revisions are kept; the user chooses or renames.

---

### 7. Replay and idempotency

- Every push carries a client-generated `operation_id` (UUIDv7). The server rejects duplicates.
- A replayed push is rejected by the monotonic counter constraint.
- A replayed *response* is caught by V3/V4.
- Chunk uploads are idempotent on `(file_id, revision, chunk_index, blake3(chunk_ciphertext))`; re-uploading an identical chunk is a no-op, a differing chunk at the same coordinates is a hard error.

---

### 8. What the server still learns

Enumerated, not hidden. See **Part VI** for the full treatment.

- Number of objects, and each object's approximate size (post-padding).
- Timing of every sync and which device performed it.
- Number of devices and their platforms (device *names* are encrypted).
- The manifest counter, which reveals write frequency.
- Object identifiers and the fact that a given object changed.

The server does **not** learn: any field content, any filename, any URL, any title, any folder or tag name, any device name, or exact object sizes.



<div style="page-break-after: always"></div>

# Part V. Backup and Recovery

---

Recovery is the single most likely place for a zero-knowledge vault to quietly acquire a backdoor. This document specifies the protocol completely, **before implementation**, and states its failure modes plainly.

---

### 1. Design rule

> A recovery mechanism that the operator can invoke is not recovery. It is a backdoor with a friendly name.

Every recovery path in SNS Vault unwraps the VEK **on the client, from a secret the client generated and the server has never seen**. The server's only role is to store an opaque blob and to rate-limit access to it.

---

### 2. The recovery key

#### Generation

```
RK            = 32 bytes CSPRNG                       // generated at vault creation, on the client
salt_recovery = 16 bytes CSPRNG
RecoveryKEK   = HKDF-SHA-256(IKM = RK, salt = salt_recovery,
                             info = "sns_vault/v1/recovery" || u16_be(key_generation),
                             L = 32)
wrapped_vek_recovery = XChaCha20Poly1305_Encrypt(RecoveryKEK, nonce, VEK, AAD(0x07, ...))
```

No Argon2id on the recovery path. The recovery key already carries 256 bits of entropy from a CSPRNG; a slow KDF would add cost for the user and nothing against an attacker. **Custom or user-chosen recovery phrases are not supported** — the moment a human picks it, the slow KDF becomes necessary and the entropy assumption collapses.

#### Presentation

- Rendered as **24 words from the BIP-39 English wordlist** (256 bits + checksum), grouped 4 per line and numbered.
- Also offered as Crockford Base32 with a checksum, for password-manager-of-last-resort storage.
- Displayed once, at vault creation, on a screen that: blocks screenshots where the platform allows it, does not permit copy without an explicit second action, and is never written to a log or crash report.
- The user must **type back three randomly-chosen words** before onboarding completes. This is not friction for its own sake — an unverified recovery key is statistically an absent one.
- Printing is offered with a plain-language "store this offline, treat it as equivalent to your master password" header.

#### Storage rules

- Never transmitted to the server. Only `wrapped_vek_recovery` and `salt_recovery` are stored server-side.
- Never emailed, never SMSed, never placed in a cloud note by the application.
- Never stored on the device in plaintext, and never in the vault itself (a recovery key inside the thing it recovers is not a recovery key).
- The client offers no "show my recovery key again" feature after onboarding. It cannot: it does not retain RK. Regeneration is possible (§4) and requires the vault to already be unlocked.

---

### 3. Using the recovery key

```
1. User selects "I have my recovery key" and enters the 24 words.
   Checksum validated locally before any network call.
2. Client fetches wrapped_vek_recovery + salt_recovery.
   → rate-limited to 5/day, audit event, push notification to every registered device.
3. Client derives RecoveryKEK locally and unwraps the VEK.
   Failure is local; the server learns only that a fetch happened.
4. Client requires the user to set a NEW master passphrase → MK' → KEK' → re-wrap the VEK.
5. MANDATORY VEK rotation (01_CRYPTO_SPEC.md §8). Not optional, not skippable.
   Rationale: if the recovery key was used, it may have been used because it was exposed.
6. A NEW recovery key is generated and must be verified. The old one is dead the moment
   wrapped_vek_recovery for the previous key_generation is deleted.
7. The device roster is reset to this device alone; every other device must re-enrol through
   the SAS ceremony (02_AUTH_AND_DEVICE_SPEC.md §4).
8. Audit events; notification to every previously-registered device and to the account email.
```

Steps 5 and 7 are what keep this from being a bypass: recovery is not a quiet side door into an unchanged vault, it is a loud, fully-observable re-keying that every other device sees.

---

### 4. Rotating the recovery key

Requires an **unlocked** vault (the VEK must be in hand). Generates a fresh `RK'`, `salt_recovery'`, and `wrapped_vek_recovery'`; deletes the previous blob; verifies deletion; audits. `key_generation` does not change.

Offered in the UI after: any suspected exposure, any device revocation, and on a 12-month reminder cadence.

---

### 5. Total loss

If both the master passphrase and the recovery key are lost, **the vault is unrecoverable**. There is no operator path, no support path, no legal path.

This is a feature and it must be sold as one — but it must be *acknowledged*, not buried:

- Onboarding presents a dedicated screen stating this in one sentence, requiring an explicit checkbox.
- The security settings page repeats it.
- The account email receives a copy at vault creation (the statement only, never the key).

---

### 6. Backups

#### Format — `sns-backup/1`

A backup is an encrypted container, self-describing and independently restorable.

```
{
  0: "SNSVBK",              // magic
  1: 1,                     // backup_format_version
  2: h'<16>',               // backup_id
  3: h'<16>',               // vault_id
  4: u16,                   // key_generation at capture time
  5: { kdf params + salt_kdf },
  6: wrapped_vek,           // under the KEK from the master passphrase at capture time
  7: wrapped_vek_recovery,  // optional; included only if the user opts in
  8: signed_manifest_envelope,
  9: [ record envelopes ],  // exactly as stored, ciphertext untouched
 10: [ file headers ],
 11: file_bodies_ref,       // inline for small backups, sidecar for large
 12: h'<32>',               // BLAKE3-256 over fields 0..11
}
```

The whole container is additionally sealed with `AAD(0x06)`.

#### Rules

**Implementation note (web build, 2026-09-28).** Two deviations from the field list above, both
deliberate and both narrowing rather than widening what the container reveals:

1. **The whole vault header is stored in place of fields 6 and 7.** The header already carries the
   wrapped VEK, the recovery wrapping, the vault id, the generation, the KDF parameters and the salt.
   Storing it verbatim guarantees a restored header is byte-identical to the one captured, instead of
   reassembled and assumed equivalent.
2. **The checksum (field 12) is computed over the sealed container and stored outside the seal.**
   Inside it would be redundant — Poly1305 already authenticates the ciphertext. Outside it does
   something the AEAD cannot: it lets a restore distinguish *this file is damaged* from *this
   passphrase is wrong*. Those are different problems with different answers, and collapsing them at
   restore time is a failure of the interface, not a detail.

The container is sealed under a key derived from a passphrase chosen for the backup and the
container's own salt, through a distinct HKDF label. It is never the VEK and never the vault's KEK:
a backup must be openable by somebody who has nothing else left.

Document bodies are inlined; the sidecar of field 11 is not implemented, and a vault whose backup
would exceed 256 MiB is refused with that reason rather than producing a file the client cannot hold.

- Backups contain **encrypted material only**. There is no default plaintext export.
- A plaintext export exists as a deliberate migration escape hatch. It requires: vault unlocked, master passphrase re-entered, a typed confirmation phrase, a warning naming the destination path, and an audit event. It is never the default and never automatic.
- A backup is restorable with the master passphrase **as it was at capture time**, or with the recovery key as it was at capture time — whichever wrappings the container includes.
- Backups are versioned. At least three generations are retained by default.
- At least one generation must be offline or on independently-credentialed storage (ransomware and account-compromise resistance).
- Restore is **tested**, not assumed: **Part XIV** requires a scheduled restore drill, and the client surfaces a "last successful restore test" date in settings, going amber after 90 days.

#### Rotation interaction — the trap

Rotating the VEK does **not** re-key existing backups. A backup captured before a rotation is still unwrappable by the old master passphrase and the old recovery key.

Therefore, after any rotation, the client MUST:
1. Prompt to create a fresh backup.
2. Prompt to securely destroy pre-rotation backups, with an explicit list of the backup files it knows about.
3. Record the outstanding-old-backup state in settings until the user confirms.

Skipping this turns rotation into theatre.

---

### 7. Restore

```
1. Read the container header; verify the BLAKE3 digest and the AAD(0x06) seal.
2. Verify the embedded signed manifest against the VaultSigningKey derived from the VEK
   once unwrapped — i.e. verify after unwrap, not before.
3. Derive KEK from the entered passphrase using the container's own KDF params;
   unwrap the VEK; on failure, fail with "wrong passphrase for this backup", never with
   a partial restore.
4. Recompute the Merkle root over the contained objects; compare to the manifest.
   Mismatch = corrupted or tampered backup, abort.
5. Restore into a NEW local vault instance. Never merge into an existing unlocked vault
   without an explicit, diffed, user-confirmed merge step.
6. If the restored key_generation is older than a generation the account has since reached,
   warn clearly and require the user to choose: adopt the restored state as the new head
   (which rolls the vault back) or restore read-only for extraction.
```

Step 6 exists because a restore is, structurally, a rollback — and the sync integrity rules in **Part IV** will correctly treat it as one. It must be a conscious decision, not a surprise.

---

### 8. Out of scope for v1

- **Shamir-split recovery** (2-of-3 shares). Attractive and well-understood, but it multiplies the surfaces where a share can leak and needs its own threat model. Phase 6, after review.
- **Emergency access / dead-man's switch.** Requires a trusted-delay mechanism and a second party's key; every simple design becomes a backdoor. Phase 6, after a dedicated security review, or never.
- **Operator-assisted recovery in any form.** Not planned, at any phase.



<div style="page-break-after: always"></div>

# Part VI. Metadata Privacy

---

Most products that call themselves zero-knowledge encrypt the password field and leave the title, the URL, the filename and the folder name in the clear. That is where the value is. This document defines exactly what SNS Vault encrypts, exactly what leaks anyway, and why.

---

### 1. Classification

| Class | Rule | Examples |
|---|---|---|
| **E — Encrypted** | Client-side AEAD, server sees ciphertext only | password, username, title, URL, notes, custom fields, TOTP seed, filename, MIME type, document body, extracted text, folder name, tag name, device name, thumbnails |
| **S — Structural** | Server sees it; required for storage and ordering | object identifiers, revisions, manifest counter, padded ciphertext sizes, sync timestamps, device identifiers and platform strings, object kind (record vs file) |
| **A — Account** | Server sees it; required to run the service | account identifier, passkey credential records, session records, audit events, billing state |

**Nothing moves from E to S for performance.** If a feature needs a field in class S, the feature is redesigned or dropped.

---

### 2. Encrypted, specifically

These are named because they are the fields commonly left in the clear elsewhere:

- **Record title** — encrypted. The sidebar list is rendered from decrypted data held in the Rust core.
- **URL / domain** — encrypted. No server-side favicon fetch (that would leak the domain to the server *and* to the favicon host). Icons are derived locally from the domain, or fetched only with an explicit per-record opt-in that states the leak.
- **Username** — encrypted.
- **Folder and tag names** — encrypted under `MetaKey`, `AAD(0x0A)`. Folder *structure* (which object is in which folder) is itself encrypted; the server stores a flat object set and learns nothing about hierarchy.
- **Filenames and MIME types** — inside the encrypted file header, never as object attributes.
- **Device names** — encrypted inside the signed manifest roster. The server sees a public key and a platform string, not "Ravi's MacBook".
- **Extracted document text and the search index** — encrypted shards, `AAD(0x08)`.
- **Favourite / pinned / sort order** — encrypted. Access-frequency ordering is a behavioural signal.

---

### 3. What leaks anyway — full disclosure

| Leak | What it enables | Why it is not eliminated |
|---|---|---|
| Object count | Rough estimate of vault size | Eliminating it needs constant-size dummy objects; cost is high, benefit low |
| Padded object size (~12% granularity) | Coarse classification (a 4 KB record vs a 40 MB scan) | Padmé is the chosen point on the size/leak curve; exact-size hiding needs fixed-size buckets and large overhead |
| Sync timing and frequency | Working hours, activity bursts, holidays | Eliminating it needs constant-rate cover traffic, which conflicts with a battery-powered, offline-first client |
| Which object changed, and when | Activity on a specific item over time | Eliminating it needs oblivious storage (ORAM/PIR); out of scope at this scale |
| Device count and platform | Inventory | Needed for the roster and for support |
| Object kind (record vs file) | Ratio of passwords to documents | Could be hidden by uniform framing; scheduled for review in Phase 5 |
| Account existence and login times | Targeting | Inherent to an authenticated service |
| Source IP (truncated) in audit events | Coarse location | Needed for the user's own security review; truncated to /24 or /48 |

**Timing correlation is the strongest remaining channel.** A server that watches a specific vault over months learns activity patterns even though it never learns content. This is stated in the product's security page, not only here.

#### Not planned for v1, and why

- **Server-side searchable encryption** — every practical scheme leaks access and search patterns that are, empirically, enough to recover content. Local search leaks strictly less.
- **PIR / ORAM** — correct, and far too expensive for a 40 GB document vault on consumer hardware.
- **Cover traffic** — meaningful only if constant-rate and always-on, which is incompatible with offline-first and with mobile battery life. Revisit if a hosted-for-organizations tier appears.

---

### 4. Local search

- The full vault is decrypted into a **Rust-resident** index after unlock. The index never enters the JS heap.
- Index shards are persisted encrypted (`IndexKey`, `AAD(0x08)`) and sync as ordinary objects, so a new device does not re-extract every document.
- Queries execute in Rust; only the matched record identifiers and the specific fields being rendered cross into the UI.
- On lock, the index is zeroized and dropped.
- **Scale limit, stated honestly:** this design is sound to roughly 10⁵ records and tens of GB of documents on a desktop. Beyond that the full-decrypt-on-unlock model needs revisiting, and the answer will be lazy per-shard decryption, not server-side search.

---

### 5. Third parties — the standing rule

> No vault-derived data leaves the client to any party other than the SNS Vault server, and what reaches that server is ciphertext.

Consequences, enforced in code review:

- **No analytics SDK in the client.** No Sentry-style automatic breadcrumb capture. Crash reporting, if enabled, is opt-in, local-first, redacted in Rust, and shows the user the exact payload before sending.
- **No remote fonts, no CDN, no remote stylesheets.** Everything is bundled. A remote font request leaks that the app is open and from where.
- **No favicon fetching** by default (see §2).
- **No telemetry on vault contents, counts or sizes.** Ever.
- **Breach checking** (Phase 5) uses k-anonymity range queries — the first 5 hex characters of the SHA-1 prefix, never the password, never the full hash — over a connection that does not carry the session cookie, and it is opt-in with the leak explained. An offline downloaded corpus is offered as the zero-leak alternative.
- **No autofill telemetry** when the extension ships.

---

### 6. Logging — prohibited content

Never logged, on the client or the server, at any level, including debug builds shipped to users:

master passphrase · MK · KEK · VEK · any subkey · any FCK · recovery key · plaintext record fields · plaintext document bytes · extracted document text · filenames · URLs · titles · folder or tag names · device names · session cookies · passkey challenges or responses · capability tokens · clipboard contents · search queries.

Enforcement:

- A `Secret<T>` wrapper type in Rust whose `Debug` and `Display` implementations print `[redacted]`, used for every one of the above. Key types additionally implement `Zeroize` and are never `Clone`.
- A CI grep gate for `println!`/`dbg!`/`console.log` in the crypto, vault, documents and search modules.
- A structured-logging allowlist on the server: fields must be explicitly declared loggable; anything undeclared is dropped rather than serialized.
- Error types carry a redacted public message and a detailed internal variant that never crosses the FFI or HTTP boundary.
- Observability pipelines (traces, metrics, APM) are subject to the same allowlist. A trace attribute containing a record identifier is acceptable; one containing a title is a defect.



<div style="page-break-after: always"></div>

# Part VII. Document Vault

---

Documents are a first-class product axis, not an attachment feature. They have a different threat surface from passwords: they are large, they leak through size, they are opened by other applications, and they leave copies on disk.

---

### 1. What makes documents different

| Property | Password record | Document |
|---|---|---|
| Size | ~1 KB | 10 KB – 2 GB |
| Memory strategy | Whole record in memory | Must stream; never fully resident |
| Size leakage | Negligible after padding | Highly identifying — must pad |
| Consumption | Rendered by our own UI | Often opened by an external application |
| Disk exposure | None | **Every naive implementation writes plaintext to a temp file** |
| Preview | N/A | Thumbnails and page renders are derived plaintext |
| Rotation cost | Re-encrypt payload | Must not re-encrypt the body |

Item 5 is the one that kills otherwise-correct designs. A perfectly encrypted vault that shells out `Start-Process temp.pdf` has written the user's client file to `%TEMP%` in plaintext, where it survives the session, the lock, and often the uninstall.

---

### 2. Cryptographic handling

Defined normatively in **Part II** §6. Summary:

- Per-file content key **FCK** (32 B CSPRNG), wrapped under `FileKEK = HKDF(VEK, "sns_vault/v1/filekek")`.
- Body encrypted with **STREAM** over XChaCha20-Poly1305, 1 MiB plaintext chunks.
- Nonce per chunk: `19-byte random prefix || u32_be(chunk_index) || u8(is_final)`.
- Chunk index and final flag additionally bound into `AAD(0x03)` — truncation and reordering both fail authentication.
- Plaintext padded to a Padmé boundary **before** chunking; the true length lives only in encrypted metadata.
- All descriptive metadata — filename, MIME type, true size, page count, tags, folder — inside `encrypted_metadata`, sealed with `AAD(0x04)`.
- Per-file keys mean a VEK rotation rewrites headers only. A 40 GB document vault rotates in seconds.

#### What the object store sees

A blob of padded ciphertext, a `storage_reference`, and a size. No name, no type, no owner-meaningful identifier.

---

### 3. Viewing documents — the core rule

> **Decrypted document bytes MUST NOT touch the filesystem unless the user explicitly asks to open the file in an external application.**

#### Default path — in-app viewing, zero disk

1. The Rust core decrypts chunk-by-chunk into a bounded in-memory buffer.
2. Bytes are served to the webview through a **custom protocol handler** registered by Tauri:

   ```
   snsvault://doc/<file_id>?token=<single-use-capability>
   ```

   - Handled entirely in Rust. No `file://`, no temp path, no local HTTP server on a port.
   - The token is single-use, bound to the file, bound to the current unlock session, and expires on lock.
   - `Range` requests supported so large PDFs stream rather than materialize.
3. The webview renders with bundled viewers:

   | Type | Viewer |
   |---|---|
   | PDF | PDF.js, bundled, **scripting and external resource loading disabled** |
   | Images (png/jpg/webp/gif/svg) | Native `<img>`; **SVG rasterized in Rust first** (SVG is script-bearing) |
   | Text, Markdown, CSV, JSON, code | In-app renderer, no remote fetch |
   | Office (docx/xlsx/pptx) | Rendered to PDF **locally** via a bundled offline converter, then PDF.js. Never uploaded anywhere |
   | Video / audio | Streamed through the same protocol handler |
   | Everything else | No preview; download or external-open only |

4. On vault lock: every outstanding capability token is invalidated, buffers are zeroized, and the webview cache for `snsvault://` is purged.

#### CSP for the document viewer webview

```
default-src 'none';
script-src 'self';
style-src 'self' 'unsafe-inline';
img-src 'self' snsvault: blob: data:;
media-src 'self' snsvault: blob:;
frame-src 'none'; object-src 'none'; child-src 'none';
connect-src 'self' snsvault:;
form-action 'none'; base-uri 'none';
```

A document must never be able to initiate a network request. This is not hypothetical: PDFs, SVGs and Office files all have well-known outbound-fetch primitives, and a malicious document in a vault is a realistic delivery vector.

#### Explicit external-open — the tracked path

When the user chooses "Open in external application":

```
1. A modal states plainly: "This will write a decrypted copy of <name> to a temporary folder so
   <app> can open it. The copy is deleted when you close the file or lock SNS Vault. Anything else
   running on this computer can read it while it is open."
   Requires explicit confirmation. Never remembered as "don't ask again".

2. The temp file is written to a dedicated directory:
     Windows  %LOCALAPPDATA%\SNSVault\open\<random>\     (ACL: current user only, inheritance disabled)
     macOS    ~/Library/Containers/.../open/<random>/     (mode 0700)
     Linux    $XDG_RUNTIME_DIR/snsvault/open/<random>/    (tmpfs where available, mode 0700)

3. The file is registered in an open-handle table held by the Rust core.

4. Reaping — the file is overwritten with random bytes, then unlinked, on ANY of:
     - the external application releasing the handle (polled)
     - vault lock (idle timeout, manual, OS sleep/session lock)
     - application exit, including via the crash handler
     - a 30-minute hard ceiling
     - the next application start (startup sweep of the open/ directory)

5. If the platform offers it, the temp directory is marked no-index, no-backup, and excluded from
   cloud sync folders. It is never placed under Documents, Desktop, Downloads, OneDrive, iCloud
   Drive or Dropbox.
```

Overwrite-then-unlink is acknowledged as **best-effort** on SSDs, copy-on-write filesystems and journaling filesystems. The honest control is full-disk encryption, which **Part VIII** lists as a deployment requirement. The overwrite reduces the window; it does not close it. The UI does not claim otherwise.

#### Editing an external file

Round-tripping an edit (open in Word, save, re-import) requires watching the temp file for modification and re-encrypting on change. It is offered, with the same warning, and the watch ends at the same reaping triggers. Conflict rules from **Part IV** §6 apply — file versions never auto-merge.

---

### 4. Thumbnails and previews

Derived plaintext is still plaintext.

- Generated **client-side only**, in Rust, never server-side, never by a third-party service.
- Stored as a separate encrypted object (`thumbnail_ref` in the parent's encrypted metadata), with its own FCK.
- Thumbnails are padded too — a distinctive aspect ratio plus a distinctive size is a fingerprint.
- Thumbnail generation for untrusted input runs in a **restricted subprocess**: seccomp-bpf on Linux, App Sandbox on macOS, a restricted token plus job object on Windows. Image and PDF parsers are the single largest memory-safety attack surface in this product. Rust decoders (`image`, `pdf-rs`) are preferred, and `panic = "abort"` is set for the sandboxed worker.
- Failure to generate a thumbnail is never fatal and never reveals parser errors to the UI beyond "preview unavailable".

---

### 5. Malware in stored documents

The server cannot scan — it has no plaintext. This is a real, accepted trade-off.

Client-side mitigations:
- Optional local hash check of the plaintext SHA-256 against a bundled or user-supplied malware hash set. Off by default; when on, it runs locally and sends nothing.
- The viewer's `default-src 'none'` CSP neutralizes the common document-delivered payloads (outbound beacon, remote template, active content).
- SVG is rasterized before display, never rendered as markup.
- Office files are converted locally with macros disabled.
- External-open hands the file to the OS, where the user's own endpoint protection applies. The warning modal is where this is communicated.

The product does **not** claim to scan documents for malware. **Part XV** states this for buyers who will ask.

---

### 6. Upload, storage and lifecycle

#### Upload

- Streaming, resumable, chunk-addressed. Idempotency key `(file_id, revision, chunk_index, blake3(chunk_ciphertext))`.
- Client-side quota check before upload; server-side quota enforcement at commit.
- The file is not referenced by the signed manifest until every chunk is acknowledged, so a partial upload is invisible rather than corrupt.
- Max 2 GiB per file in v1. Larger files are rejected with a clear message, not silently truncated.

#### Deletion and orphan collection

```
user deletes file
  → client writes a signed tombstone leaf into the manifest
  → server marks the object unreferenced, records unreferenced_since
  → after the retention window (default 30 days, configurable), a sweeper deletes the object
  → the sweeper deletes ONLY objects unreferenced by every manifest within the retention window,
    which protects against a bad client publishing a manifest that omits live files
```

The retention window is also the undelete window. The client exposes a Trash view sourced from tombstoned-but-not-swept objects.

#### Versioning

Document revisions are retained: default 10 versions or 90 days, whichever is larger, user-configurable. Versions are ordinary encrypted objects with their own `revision` and their own manifest leaves, so version history is integrity-protected like everything else.

#### Quota

Per-account storage quota enforced server-side on the ciphertext size. The client displays quota with an explicit note that padding overhead (~12%) is included. Quota exhaustion blocks new uploads; it never deletes anything.

---

### 7. Search across documents

- Full-text extraction happens **on the client**, in Rust, at import time.
- The extracted text feeds the same encrypted local index as password records (**Part VI** §4), sealed with `AAD(0x08)` under `IndexKey`.
- No text, no term, no hash of any term, and no query is ever sent to the server.
- Extraction for untrusted documents runs in the same sandboxed worker as thumbnailing.
- Index shards sync as ordinary encrypted objects so a new device does not have to re-extract 40 GB.

---

### 8. Legal-practice considerations

This vault is intended, among other uses, to hold client documents. That raises requirements the cryptography does not by itself satisfy — matter-scoped folders, retention and destruction schedules, legal hold, and access records. These are specified in **Part XV**; they are product requirements, not security controls, and they are deliberately kept out of this document so that neither set is weakened to fit the other.

One interaction matters here: **legal hold must suspend both the version-retention sweeper and the orphan collector** for objects under hold. The hold flag lives in encrypted metadata (the server must not learn which matters are under hold), so enforcement is client-side, and the retention window is the backstop.



<div style="page-break-after: always"></div>

# Part VIII. Client Hardening

---

"Clear sensitive buffers where practical" is not a specification. In JavaScript it is not even possible — strings are immutable and the garbage collector copies them. This document defines where secrets are allowed to exist and how they are destroyed.

---

### 1. The boundary rule

> **All key material and all decrypted vault state live in the Rust core. Nothing that is a secret crosses into JavaScript except the individual field values currently being displayed.**

```
┌─────────────────────────────────────────── webview (JS/TS) ──────┐
│  UI only. Holds: the fields currently on screen.                  │
│  Never holds: MK, KEK, VEK, subkeys, FCKs, the recovery key,      │
│               the decrypted index, whole records, document bytes. │
└──────────────────────────┬────────────────────────────────────────┘
                           │  Tauri IPC — narrow, typed, per-field
┌──────────────────────────┴────────────── vault_core (Rust) ──────┐
│  Argon2id · HKDF · XChaCha20-Poly1305 · Ed25519 · BLAKE3          │
│  VEK + subkey set (Zeroizing, mlock'd)                            │
│  Decrypted search index                                           │
│  Document streaming + snsvault:// protocol handler                │
│  Lock state machine · unlock backoff · open-handle reaper         │
└───────────────────────────────────────────────────────────────────┘
```

The IPC surface is the security boundary and is reviewed as such. It exposes verbs (`unlock`, `search`, `get_field`, `save_record`, `open_document`), never accessors for key material. There is no `get_vault_key`, no `export_key`, no debug command that returns raw secrets — not behind a flag, not in development builds that share a codepath with release.

#### Why Tauri rather than Electron

Tauri gives a native Rust process as the primary runtime with the webview as a *client* of it. Electron's main process is Node, which puts key material in a JS heap by construction. This is a security decision, not an ergonomics one, and it is the reason the stack choice is not negotiable downward.

---

### 2. Key lifetime in memory

```rust
// Illustrative — every key type follows this shape.
#[derive(Zeroize, ZeroizeOnDrop)]
struct VaultKey([u8; 32]);
// No Clone. No Copy. No Debug (or Debug prints "[redacted]"). No Serialize.
```

Requirements:

- Every key type: `Zeroize + ZeroizeOnDrop`, no `Clone`, no `Copy`, no `Serialize`, redacted `Debug`.
- Key pages are locked into RAM: `VirtualLock` (Windows), `mlock` (POSIX). Allocation via a dedicated locked-page allocator so keys never share a page with ordinary heap data.
- `madvise(MADV_DONTDUMP)` on key pages where available.
- Core dumps disabled: `setrlimit(RLIMIT_CORE, 0)` on POSIX; `WerRegisterExcludedMemoryBlock` plus a custom unhandled-exception filter on Windows that zeroizes before the crash handler runs.
- The Rust core is built with `panic = "abort"` for the sandboxed workers, and the panic hook zeroizes the key registry before aborting.
- Plaintext document chunks live in a fixed pool of locked buffers, reused and zeroized between chunks, so a 2 GB file never produces 2 GB of unzeroized heap.

#### What cannot be controlled, stated plainly

Swap files, hibernation images, VM snapshots, and memory-compression stores may capture pages despite `mlock` (which is advisory against hibernation in particular). The honest control is **full-disk encryption**, which is a documented deployment requirement and is checked at first run:

- Windows: BitLocker status via WMI.
- macOS: FileVault via `fdesetup status`.
- Linux: LUKS presence on the root device.

If FDE is absent, the client shows a persistent, dismissable-per-session warning explaining what it does and does not protect. It does not refuse to run — refusing would push users to worse tools — but it does not pretend either.

---

### 3. Lock state machine

```
LOCKED ──unlock(passphrase)──► UNLOCKING ──ok──► UNLOCKED ──lock trigger──► LOCKING ──► LOCKED
   ▲                              │ fail                                       │
   └──────────backoff─────────────┘                                            │
                                   (LOCKING is not interruptible and always completes)
```

#### Lock triggers

| Trigger | Platform mechanism |
|---|---|
| Idle timeout (default 5 min, max 60, "never" not offered) | Input-idle detection in the native layer, not a JS timer |
| Manual lock | UI, tray, global hotkey |
| OS session lock / switch | `WM_WTSSESSION_CHANGE` · `com.apple.screenIsLocked` · logind `Lock` signal |
| Sleep / suspend | `PBT_APMSUSPEND` · `NSWorkspaceWillSleepNotification` · logind `PrepareForSleep` |
| Screensaver activation | Platform notification |
| Process suspension / app backgrounded | Platform lifecycle callback |
| Window minimized (optional, default off) | Window event |
| Application exit, including crash | Panic hook + exception filter |

Idle detection uses OS-level input idle time, because a JS timer stops firing when the webview is throttled — which is precisely when the machine is unattended.

#### On lock, in order

```
1. Invalidate every outstanding snsvault:// capability token.
2. Reap external-open temp files: overwrite with random bytes, unlink (06_DOCUMENT_VAULT_SPEC.md §3).
3. Drop and zeroize the decrypted search index.
4. Zeroize every subkey, then the VEK, then the KEK, then MK.
5. Clear the clipboard if it still holds vault-sourced data (§4).
6. Post a lock event to the webview; the UI clears all rendered fields and its own component state.
7. Purge the webview's snsvault:// cache and in-memory blobs.
8. Zeroize the locked-buffer pool.
```

Steps 1–5 happen in Rust and complete before the UI is told anything, so a compromised or hung webview cannot delay them.

---

### 4. Clipboard

Copying a password to the clipboard is a deliberate, acknowledged leak into shared OS state. The controls reduce its duration and its propagation.

#### Windows — the important one

Windows Clipboard History and Cloud Clipboard will otherwise copy the password to a system store and to the user's Microsoft account across devices. Both must be suppressed by registering these clipboard formats alongside the data:

```
ExcludeClipboardContentFromMonitorProcessing
CanIncludeInClipboardHistory        → 0
CanUploadToCloudClipboard           → 0
```

Omitting these is a defect, not a nicety: without them a "clears in 30 seconds" clipboard entry persists in Win+V history indefinitely and syncs to other machines.

#### macOS

Set `org.nspasteboard.ConcealedType` so clipboard-manager utilities skip the entry. Universal Clipboard cannot be suppressed by an application; the UI notes this on macOS.

#### Linux

Prefer the CLIPBOARD selection over PRIMARY (PRIMARY is pasted by a middle-click and is trivially harvested). Clear both on lock.

#### Behaviour everywhere

- Copy only on an explicit user action. Never on selection, never on focus, never automatically.
- Auto-clear after a configurable interval, default **20 seconds**, maximum 120.
- Clear only if the clipboard still contains our value — never clobber something the user copied afterwards. Compare against a stored hash of the copied value, not the value itself.
- Clear on lock, on application exit, and on the timer, whichever comes first.
- A manual "clear clipboard now" action, always available.
- Clipboard contents are never logged, never included in crash reports, never in analytics.
- The UI states, once, that some applications and operating systems can still observe the clipboard. Overpromising here is worse than the leak.

Preferred alternatives, offered above copy in the UI: type-into-field via the autofill extension (Phase 6), drag-and-drop of the value, and reveal-on-hold.

---

### 5. Webview hardening

- Strict CSP, per **Part VII** §3. `default-src 'none'` as the base, `object-src 'none'`, `base-uri 'none'`, `form-action 'none'`.
- No remote origins at all. Every asset, font, script and style is bundled. A remote request from the vault UI is a defect.
- Navigation allowlist enforced in Rust: the webview may load only the application origin and `snsvault://`. Every other navigation is cancelled and, if it is an `http(s)` link the user clicked, opened in the system browser instead.
- No `eval`, no `new Function`, no `dangerouslySetInnerHTML` outside a reviewed sanitizer, no inline event handlers.
- DevTools disabled in release builds.
- Context menus and drag-and-drop of arbitrary local files into the webview are constrained to the import flow.
- Auto-updater is the only outbound network path other than the API client, and it is certificate-pinned (**Part X**).

---

### 6. Local storage at rest

- The local vault cache is stored **encrypted** — the same record and file envelopes as on the server, not a decrypted convenience copy. A stolen locked device yields the same ciphertext the server holds, no more.
- SQLite with encrypted payload columns; the database file itself is not a security boundary and is not relied upon as one.
- Local-only, never-synced state (unlock backoff counters, `last_seen_manifest_counter`, `last_seen_envelope_hash`, the FDE warning acknowledgement) lives in **OS secure storage**, so the server cannot roll it back and the user cannot trivially reset it.
- The decrypted index exists only in locked RAM. It is never persisted decrypted, not even as a "fast unlock" cache.
- No "remember my master password" option exists. Biometric unlock (Phase 4) stores the *VEK* wrapped by a platform-held key requiring user presence — it never stores the passphrase, and it is always in addition to, never instead of, the passphrase.

---

### 7. Untrusted input

Every parser that touches data from outside is a target: encrypted envelopes from a malicious server, documents from anywhere, backup containers, and imported vault files from competitors.

- CBOR decoding with strict limits: maximum nesting depth, maximum collection length, maximum allocation, no indefinite-length items, rejection of non-canonical encodings.
- Allocation is bounded before it is performed — a length field never drives an allocation without a cap check.
- Document parsers (PDF, image, Office) run in the **sandboxed worker** described in **Part VII** §4: seccomp-bpf / App Sandbox / restricted token + job object, no filesystem access beyond the passed handle, no network.
- A malformed or malicious object must produce a clean error. It must never crash the client, never bypass authorization, never leak memory contents in an error message, and never leave the vault unlocked in an inconsistent state.
- Fuzzing is mandatory for: the CBOR envelope parser, the STREAM chunk reader, the backup container parser, and the manifest verifier. `cargo-fuzz` targets live in `tests/fuzz/` and run in CI on a schedule, with the corpus committed.

---

### 8. Build hardening

- Release builds: `lto = true`, `codegen-units = 1`, `panic = "abort"` for workers, debug symbols stripped from shipped binaries and retained separately for symbolication.
- Control Flow Guard (Windows), stack protector, RELRO + BIND_NOW, PIE/ASLR, NX — verified in CI with `winchecksec` / `checksec`, failing the build if a mitigation is absent.
- Hardened runtime and notarization on macOS; the entitlement set is minimal and reviewed on every change.
- `#![forbid(unsafe_code)]` in `vault_core`. Any `unsafe` elsewhere requires a written justification in the module header and a named reviewer.
- `cargo-deny` for licences, advisories and duplicate dependencies; `cargo-audit` in CI; both gate the build.

---

### 9. The web build (decided 2026-09-22)

**Platform order: web application first, desktop application second.** Both run the same Rust core crate (`src/core`). The web build compiles it to WebAssembly; the desktop build will link it natively under Tauri. The cryptographic format is identical, so a vault created in the browser opens on the desktop unchanged.

#### How the boundary maps to the browser

| Desktop (Tauri) | Web |
|---|---|
| Rust process owns keys | Rust core compiled to WASM, running in a **dedicated Web Worker** |
| Webview renders UI | Page main thread renders UI |
| Narrow typed Tauri IPC | Narrow typed `postMessage` protocol (`src/app/src/vault/protocol.ts`) |
| Local encrypted SQLite | IndexedDB, **written only by the worker**, holding envelopes and the header only |

The worker has its own heap. The page never holds a key, an envelope, or the decrypted vault — only the fields it is currently rendering. Passphrase bytes are *transferred* (not copied) into the worker and zeroized by the core on arrival, and wasm-bindgen copies the zeroed buffer back over the caller's array.

#### What the web build cannot do that the desktop build can

These are inherent to browsers, not implementation gaps. They are stated here so no one mistakes the web build for the desktop build's equal.

1. **The server delivers the code on every page load.** This is the fundamental limit of browser cryptography. Whoever controls the host serving the app can serve a modified app that captures the master passphrase as it is typed — defeating zero knowledge completely, with no cryptographic control able to detect it. It is adversary **A3 and A8 combined, on every visit**. Mitigations, by level:
   - **L1:** strict Content-Security-Policy, no third-party origins, no CDN, self-hosted assets.
   - **L5:** Subresource Integrity on every asset; `frame-ancestors 'none'`, HSTS preload, and the CSP sent as real HTTP headers.
   - **L8:** reproducible builds with published hashes; a signed release manifest; an optional verifier browser extension that checks served assets against the published hashes; an installable pinned PWA.
   - **The real answer is the desktop build**, where code arrives once, signed, through a pinned update channel (Part X). Users holding **REAL** or **SENSITIVE** data should be steered to it.
2. **The typed passphrase exists as a JavaScript string** in the page before it is encoded. JS strings are immutable and cannot be zeroized. The page clears its references immediately; the garbage collector decides when the memory is reused.
3. **WASM linear memory is readable by any code running in the worker.** It is isolated from the page's heap, not from the worker's own JS. `mlock`, `MADV_DONTDUMP` and core-dump suppression do not exist in a browser. Zeroization still works — unlike JS strings, WASM memory can be overwritten — so key lifetime is controlled; key *residency* is not protected from a compromised worker.
4. **Clipboard control is weaker.** The Windows clipboard-history and cloud-clipboard exclusion formats (Part VIII §4) are not reachable from a web page. Timed clearing works; history exclusion does not.
5. **Browser extensions** with broad host permissions can read the page's DOM, including revealed passwords. They cannot read the worker's memory.
6. **Storage can be evicted.** IndexedDB is best-effort unless `navigator.storage.persist()` is granted, and users clear site data. Backups (Part V) matter more on the web, not less.
7. **Lock triggers are coarser.** There is no OS session-lock or sleep event. The web build locks on idle (Page Visibility + input idle), on tab close, and manually.

#### Consequence for data classes

The web build's data-class ceiling is **one step lower than the desktop build's at every ladder level from L7 onward**: at L7–L8 the web build stays at **LOW** until the L8 code-delivery mitigations ship, and it does not reach **SENSITIVE** at L9 unless the verifier extension or pinned PWA is in use. Client documents and privileged material belong in the desktop build.



<div style="page-break-after: always"></div>

# Part IX. Step-Up Authentication and Guarded Items

---

This document answers a specific question: **when the user reveals a password, should something else be required — a tap on the phone, a hardware key, a biometric?**

Yes. But most products implement it as a UI gate, which is theatre. This specification defines two tiers, and is explicit about which one is real.

---

### 1. The problem with the obvious design

The naive implementation is: before showing a password, ask the server to push a prompt to the user's phone; on approval, show it.

That is worthless against the threat that matters. The vault is already unlocked, so the VEK is in memory and the plaintext is already derivable. Malware on the endpoint (adversary A7) simply reads the decrypted record and never invokes the prompt. A server-mediated approval that gates a UI action protects against nothing a locked screen does not already protect against.

**A second factor that does not participate in the decryption is not a second factor.**

So SNS Vault defines:

| Tier | Name | What it is | Stops |
|---|---|---|---|
| **A** | Presence gate | Local user-presence check before reveal/copy/autofill | Shoulder-surfers, walk-up access, an unattended unlocked screen |
| **B** | **Guarded item** | The item's key is cryptographically split; a second device must participate in every decryption | **Bulk exfiltration by malware on the unlocked endpoint** |
| **C** | Dual control | Two guardians must participate | Single-person compromise; partner sign-off for a firm |

Tier A is honest convenience. Tier B is the real control, and it is the answer to the question.

---

### 2. Tier A — presence gate

A local check, performed by the platform, before a sensitive action.

- Windows Hello, Touch ID / Optic ID, Android BiometricPrompt, or a FIDO2 security key tap.
- Implemented as a WebAuthn assertion with `userVerification: "required"` against a locally-registered credential, or the platform biometric API directly.
- Triggers, each independently configurable: reveal a password, copy to clipboard, autofill, view a document, export, change security settings, approve a new device.
- Optional re-prompt for the master passphrase instead of biometrics, for users who prefer it.
- A configurable grace window (default 60 s, max 5 min) so that revealing three fields of one record is not three prompts.

#### Stated honestly in the UI

> *"This asks for your fingerprint before showing a password. It stops someone using your computer while you are away from it. It does not stop software already running on this computer — for that, use a guarded item."*

Products that describe Tier A as protection against malware are misleading their users. SNS Vault does not.

---

### 3. Tier B — guarded items

#### The property

A guarded item's plaintext **cannot be derived from the unlocked vault alone.** Decryption requires a live, user-approved operation on a separate device. Malware holding the VEK, the entire local database and full memory access still cannot open a guarded item without a physical tap on the guardian, once per item, with the item named on the guardian's screen.

This converts the worst realistic outcome — silent bulk exfiltration of an entire vault — into an attack that requires one visible, attributable human action per secret.

#### Guardian types

| Guardian | Secret source | Notes |
|---|---|---|
| **Paired mobile device** | X25519 private key in Secure Enclave / StrongBox, user-presence required | The richest experience: shows what is being requested, keeps its own approval log |
| **FIDO2 security key** | WebAuthn `prf` extension (HMAC-secret), per-credential, salt-derived | No screen, so no request context — a tap is a tap. Excellent as a backup guardian |
| **A second desktop** | Same X25519 construction as mobile | For users without a phone they will carry |

At least **two guardians** are required when guarded items are first enabled. A single guardian is a single point of permanent data loss, and the onboarding flow does not allow it without an explicit, warned override.

#### Construction — wrapping

Per guarded item, on every write:

```
IK                  = 32 B CSPRNG                            // item key
(e_priv, e_pub)     = X25519 keypair, ephemeral, per wrap
Z_i                 = X25519(e_priv, guardian_pub_i)         // one per enrolled guardian
WK_i                = HKDF(ikm  = VEK || Z_i,
                           salt = item_id,
                           info = "sns_vault/v1/guarded" || u16_be(key_generation),
                           L    = 32)
wrapped_ik_i        = AEAD(WK_i, nonce_i, IK, AAD(0x0B, item_id, revision, key_generation))

record_payload      = AEAD(HKDF(IK, "sns_vault/v1/guarded-record"), nonce, padded_plaintext,
                           AAD(0x01, item_id, revision, key_generation))
```

Stored with the item: `e_pub`, and one `wrapped_ik_i` per guardian, each tagged with its `guardian_key_id`. The ephemeral private key is destroyed immediately after wrapping.

For a **FIDO2 guardian**, `Z_i` is instead `PRF(credential_i, salt = item_id || u16_be(key_generation))` obtained through the WebAuthn `prf` extension. The rest is identical.

`WK` requires **both** the VEK and `Z`. Neither alone is sufficient:

- A compromised desktop has the VEK and `e_pub`. It cannot compute `Z` without the guardian's private key.
- A compromised or coerced guardian can compute `Z`. It cannot decrypt without the VEK, which it never holds.
- The server holds neither.

#### Construction — reveal

```
1. Desktop generates an ephemeral session keypair (s_priv, s_pub).

2. Desktop builds a request:
     { request_id, item_id, item_title, requesting_device_pubkey, s_pub, issued_at }
   — signs it with its device key
   — seals it to guardian_pub (HPKE / X25519 + XChaCha20-Poly1305)
   — hands the sealed blob to the server, which relays it. The server sees an opaque blob.

3. Guardian unseals, verifies the device signature against the roster in the SIGNED MANIFEST
   (#part-iv-synchronization-and-integrity) — not against anything the server asserts.

4. Guardian DISPLAYS the request in full:
        ┌──────────────────────────────────────────┐
        │  Approve access?                          │
        │                                           │
        │  Item      Chase Bank — personal          │
        │  Device    Ravi's ThinkPad (Windows)      │
        │  Location  Ahmedabad · 14:22              │
        │  Requests from this device today: 3       │
        │                                           │
        │        [ Deny ]        [ Approve ]        │
        └──────────────────────────────────────────┘
   and requires biometric user presence to approve.

5. Guardian computes Z = X25519(guardian_priv, e_pub), seals Z to s_pub, signs the response,
   and relays it back.

6. Desktop unseals Z, derives WK, unwraps IK, decrypts the item.

7. RATCHET — the desktop immediately re-wraps the item with a fresh ephemeral (e_priv', e_pub')
   and publishes a new revision. The Z that was just released is now dead.
```

Step 4 is where the security actually lives. The user sees **which item** and **which device** before approving, so a malware-driven request for an item the user is not currently opening is visible as an anomaly rather than an invisible one.

Step 7 means a captured `Z` has no future value. It opened one revision of one item, and that revision no longer exists.

#### Anti-fatigue controls

Approval fatigue is how push-based second factors fail in the real world. Mitigations, all mandatory:

- **Number matching** for high-sensitivity items: the desktop displays two digits, the guardian asks the user to type them. Blind tapping is not possible.
- **Rate display**: every prompt shows how many requests this device has made today.
- **Burst lockout**: more than N requests (default 5) in 60 seconds auto-denies and raises an alert on every device. Malware iterating the vault trips this immediately.
- **No "approve all"**, no "remember this device for 30 days", no batch approval. Each item, each time.
- **Denial is logged** and surfaced prominently. An unexpected denial is the strongest compromise signal this product can generate, and it is treated as one.
- Requests expire in **60 seconds** and are single-use, bound to `request_id`.

#### What the server can and cannot do

| Server action | Result |
|---|---|
| Read a request or response | No — sealed end to end between roster-verified devices |
| Forge a request | No — device-signed, verified against the signed-manifest roster |
| Replay an approval | No — single-use `request_id`, 60-second expiry, ratcheted item |
| Deny or delay relay | **Yes** — availability only. The user sees "guardian unreachable" |
| Learn which items are guarded and when they were opened | **Yes, partially** — timing and frequency of relayed blobs. Documented in **Part VI** |

The relay is deliberately dumb. If the relay is unavailable, guardians on the same local network fall back to direct local discovery (mDNS + the same sealed protocol), and a QR/camera channel is offered for fully offline approval.

---

### 4. Tier C — dual control

For items where one person should not be able to act alone: a firm's escrow credentials, a root account, a matter that needs partner sign-off.

```
WK = HKDF(ikm = VEK || Z_1 || Z_2, salt = item_id, info = "sns_vault/v1/dual", L = 32)
```

Both guardians must approve within a shared 5-minute window. Each sees the other's identity in the prompt. Either denial fails the operation.

The two guardians may belong to different people. The vault does not yet support multi-user sharing (Phase 8), so in v1 this is one user with two devices, or one user plus a colleague's device enrolled purely as a guardian — that colleague can approve access but has no VEK and therefore can never read the item alone.

---

### 5. Losing a guardian

Guarded items are unavailable without a guardian. **This is the feature, and it is also the danger.**

| Situation | Path |
|---|---|
| One of two guardians lost | Use the remaining guardian; enrol a replacement; all guarded items are re-wrapped to the new set |
| All guardians lost | Recovery key required (**Part V**): downgrades every guarded item to standard tier, forces a full VEK rotation, resets the device roster, and requires re-enrolling guardians. Loud, audited, notified to every device |
| Guardian stolen | Revoke it from the roster; re-wrap every guarded item excluding it; rotate the VEK. A stolen guardian alone cannot read anything — it has no VEK |
| Guardian destroyed, no recovery key, no second guardian | **Guarded items are permanently unreadable.** Standard-tier items remain accessible |

Onboarding for guarded items presents this as a dedicated screen with an explicit checkbox, in the same way as the total-loss acknowledgement for the recovery key. The default configuration — two guardians plus a recovery key — makes the last row require three simultaneous failures.

Every guarded item is marked in the UI, and a settings page lists exactly how many exist, which guardians can open them, and what happens if each is lost.

---

### 6. Built-in authenticator — TOTP and passkeys

A separate reading of the same question: should the vault itself act as an authenticator app?

#### TOTP (Phase 8)

- RFC 6238 TOTP generation, with the seed stored as an encrypted field like any other.
- Import by QR scan (camera handled in the sandboxed worker — a QR code is untrusted input) or by manual entry. Export is supported; a vault that holds seeds hostage is a worse product.
- Codes are generated **in the Rust core**, never in the JS heap, and are cleared on lock.

**The warning the product must give, and most do not:**

> *"Storing a two-factor code in the same vault as the password means one compromise gives an attacker both. That is convenience, not two-factor authentication."*

The mitigations offered, in order of preference:
1. Keep TOTP seeds on a **separate device** — the mobile app holds seeds, the desktop holds passwords.
2. Mark TOTP-bearing records as **guarded** (Tier B), so a compromised desktop cannot silently obtain both factors.
3. Accept the trade-off, having been told plainly what it is.

Default for new TOTP entries on a vault with guardians enrolled: **guarded**.

#### Vault as a passkey provider (Phase 8)

Storing WebAuthn discoverable credentials in the vault makes the vault an authenticator. That is a meaningful feature and a meaningful risk concentration.

- Private keys are ordinary guarded items — a passkey assertion always requires a guardian tap.
- Platform integration via the OS credential-provider APIs (Windows, macOS, iOS, Android).
- Origin binding enforced by WebAuthn itself, which is the point: passkeys are phishing-resistant in a way stored passwords are not.
- Requires its own threat-model review before work begins (**ROADMAP_AND_PHASES.md**, Phase 8).

---

### 7. What this is not

- It is **not** the account passkey. Account authentication proves who is talking to the server (**Part III**). Guardians participate in decryption. Different keys, different purpose, different failure modes.
- It is **not** a server-side permission. The server can deny relay; it can never grant access.
- It is **not** protection against malware for standard-tier items. Only guarded items get that property, and the UI never implies otherwise.
- It is **not** a substitute for auto-lock, short timeouts, or endpoint security.

---

### 8. Defaults

| Setting | Default | Rationale |
|---|---|---|
| Tier A presence gate on reveal | **On** | Near-zero friction, meaningful against walk-up access |
| Tier A on copy / autofill | On | Same |
| Tier A grace window | 60 s | One prompt per working interaction, not per field |
| Guarded tier | **Off until at least two guardians are enrolled** | Never create a single point of permanent loss silently |
| Auto-guard new items | Off, with a prompt for items the client detects as high-value (banking, email, domain registrar, TOTP-bearing) | Suggest, do not surprise |
| Number matching | On for guarded items | Defeats blind approval |
| Burst lockout | 5 requests / 60 s | Malware iterating a vault trips it on the sixth item |
| Request expiry | 60 s, single use | |
| Dual control | Off | Opt-in per item |

---

### 9. Acceptance tests

| ID | Test | Pass criterion |
|---|---|---|
| AT-55 | With the vault unlocked, a simulated attacker with full VEK access and full memory access attempts to decrypt a guarded item | Fails. `Z` is unobtainable without the guardian |
| AT-56 | Capture a `Z` response, then replay it against the same item after the ratchet | Fails — the item has been re-wrapped |
| AT-57 | Server attempts to forge an approval request and an approval response | Both rejected — device signatures verified against the signed-manifest roster |
| AT-58 | Server attempts to read a relayed request or response | Opaque; canary sweep clean |
| AT-59 | Malware iterates 20 guarded items in sequence | Burst lockout at the sixth; alert raised on every device |
| AT-60 | Guardian prompt content | Item name and requesting device are displayed before approval, and match the actual request |
| AT-61 | Lose all guardians, then recover with the recovery key | Items downgrade to standard tier; VEK rotation forced; roster reset; every device notified |
| AT-62 | Tier A presence gate across Windows Hello, Touch ID, Android BiometricPrompt and a FIDO2 key | Gate enforced on every configured trigger; the grace window behaves as specified |
| AT-63 | FIDO2 `prf` guardian: wrap and reveal | Works; a different credential cannot produce the same `Z` |
| AT-64 | Dual-control item with one approval and one denial | Operation fails; both outcomes audited |

---

### 10. AAD allocation

This document allocates one new context tag to the table in **Part II** §4:

| `context_tag` | Context | `object_id` | `revision` | `context_extra` |
|---|---|---|---|---|
| `0x0B` | Wrapped item key (guarded item) | item_id | item revision | `guardian_key_id` (16 bytes) |
| `0x0C` | Vault secrets — identity signing key and guard key, under a VEK subkey (web build) | vault_id | key generation | — |
| `0x0D` | Roster device or guardian name, under a guard-key subkey (web build) | vault_id | 0 | — |

**Implementation note (web build, 2026-09-29).** Guarded items, guardians and SAS device approval
are built and drilled (see the roadmap, L7). Where the build departs from the text above, it does so
deliberately, and says so here:

1. **`WK` derives from a guard key `GK`, not from the VEK.** `GK` is a random 32-byte key held
   with the vault's identity key under tag `0x0C`. Guarded items therefore survive a VEK rotation
   untouched. The cost: after a VEK exposure the guardians are the only barrier left around guarded
   items, since `GK` is recoverable by anyone holding the VEK.
2. **The SAS covers key fingerprints** — BLAKE3 over each party's Ed25519 ‖ X25519 public keys —
   plus the vault id and a fresh nonce, rather than the raw keys.
3. **Device keys are independent.** Each device and guardian generates its own Ed25519 and X25519
   keys; the L6 VEK-derived device keys are retired on first unlock, and the vault's manifest is
   signed by a stable vault identity key.
4. **Guardians hold no vault.** A guardian is a separate browser (guardian mode) with one key pair
   and a server session scoped to the relay; the server refuses it every vault route.
5. **The presence gate is passphrase re-entry** in the web build (default on, 5-minute grace). The
   biometric variants of AT-62 wait for the desktop build. Approving a device and adding a guardian
   always require the passphrase within the last five minutes, whatever the gate setting.
6. **A guardian shows the item title the requester claims.** It cannot read the vault to check it.
   AT-60's "match the actual request" is met for the requesting device and freshness, not for the
   title. Logged as F-0025.
7. **AT-59's alert on every device is not built.** The guardian locks out and says so; the vault
   devices are not yet told. Logged as F-0030.
8. **"I've lost my guardians" inside an unlocked vault** un-guards with the recovery key, revokes
   every guardian, rotates the VEK and issues a new recovery key — AT-61's rotation and roster reset,
   on the path where the passphrase is still known.



<div style="page-break-after: always"></div>

# Part X. Supply Chain and Update Security

---

A malicious update defeats every cryptographic control in this product by exfiltrating keys from the client. Update integrity is therefore part of the security model, ranked alongside the cryptography — not a release-engineering detail.

---

### 1. Dependencies

- Lockfiles (`Cargo.lock`, `package-lock.json`) committed for every workspace, including the desktop shell.
- Exact-pinned versions for everything in the cryptographic and parsing path. Ranges are permitted only for leaf development tooling.
- `cargo-audit` and `npm audit` gate CI. `cargo-deny` enforces the licence allowlist, the advisory database, and a ban on duplicate versions of cryptographic crates (two versions of `chacha20poly1305` in one binary is a defect).
- **High-risk dependency review** — any crate or package in this list requires a written review, recorded in **ROADMAP_AND_PHASES.md**, before adoption and on every major-version bump:
  - anything performing cryptography
  - anything parsing untrusted input (CBOR, PDF, image, Office, archive)
  - anything with a build script (`build.rs`) or an npm `postinstall`
  - anything with `unsafe` in a hot path
  - anything transitively pulled in by the above
- Dependency count is treated as an attack-surface metric and reported in CI. A pull request that adds more than 5 transitive dependencies needs a justification.
- `npm` installs run with `--ignore-scripts` in CI and in the release pipeline. Any package genuinely requiring a build script is vendored and reviewed.
- Vendored copies of the cryptographic crates are pinned by commit hash, not tag.

---

### 2. SBOM and provenance

- A CycloneDX SBOM is generated for every release and published alongside it.
- SLSA build provenance at level 3 or better: hermetic, isolated builds on ephemeral runners, with signed provenance attestations.
- Reproducible builds wherever the toolchain allows. Where a target cannot be made reproducible, that is documented per-platform with the reason, rather than quietly dropped.
- Build inputs are pinned by digest: base images, toolchain versions, and the Rust/Node versions themselves.

---

### 3. Release signing

| Artifact | Signature |
|---|---|
| Windows installer + binaries | Authenticode, EV certificate, HSM-held key |
| macOS app bundle | Apple Developer ID + hardened runtime + notarization |
| Linux packages / AppImage | `minisign`/Ed25519 detached signature, plus distro-native signing where applicable |
| Update manifest | Ed25519 over the canonical manifest, key held offline |
| SBOM + provenance | Signed alongside the artifacts |

#### Key custody

- Release-signing keys live in an HSM or a hardware token, never on a developer workstation and never in CI environment variables.
- Signing requires **two-person authorization**. A single compromised maintainer account cannot ship a build.
- Release keys are separate from, and never interchangeable with, developer commit-signing keys, infrastructure credentials, or the update-channel TLS key.
- An offline root signs the online release key; the root is used only to rotate or revoke it.

---

### 4. Update channel

```
client ──TLS 1.3, certificate-pinned──► update endpoint
       ◄── signed update manifest { version, platform, sha256, min_supported_version, signature }
       ── downloads artifact
       ── verifies Ed25519 manifest signature against a PINNED public key compiled into the binary
       ── verifies artifact SHA-256 against the manifest
       ── verifies platform code signature (Authenticode / codesign)
       ── ONLY THEN installs
```

Rules:

- The pinned update public key is compiled into the client. A server-supplied key is never trusted, under any circumstance.
- **Downgrade protection:** the client refuses any version below `min_supported_version` and below its own current version, unless the user performs an explicit, warned, offline rollback.
- Update checks carry no vault-derived data, no account identifier, and no session cookie. The update client is a separate code path from the API client.
- Updates are never installed while the vault is unlocked. The client locks first, then installs.
- Signature verification happens before the artifact is made executable and before any installer runs.
- A failed verification is a hard stop with a visible, non-dismissable error and an audit entry. It is never retried silently against the same artifact.

---

### 5. Compromise response

A documented, rehearsed procedure — not an improvisation on the day.

```
1. DETECT     Anomalous release, external report, signing-log discrepancy, or SBOM mismatch.
2. HALT       Disable the update endpoint (fail closed: clients that cannot verify do not install).
3. REVOKE     Publish a signed revocation of the compromised version(s) and, if the signing key is
              implicated, of the release key itself via the offline root.
4. NOTIFY     In-app notice, email to every account, public advisory with a CVE where applicable.
              Timeline: initial notice within 24 hours of confirmation.
5. ASSESS     Determine whether client-side key exfiltration was possible in the affected build.
              If it was, the guidance is unambiguous: users must rotate the VEK, change the master
              passphrase, generate a new recovery key, and rotate the credentials stored in the vault.
6. REMEDIATE  Ship a signed fixed version. Force-prompt the update.
7. POST-MORTEM Published publicly, including what the signing and review process failed to catch.
```

The client supports a **revocation list**: a signed list of known-bad versions, checked on every update and on startup. A client running a revoked version refuses to unlock and displays remediation instructions.

---

### 6. Build and source integrity

- Signed commits required on `main`; unsigned commits are rejected by branch protection.
- Two-person review on every change to: `vault_core`, anything under `security/`, the update client, the release pipeline, and the dependency manifests.
- No direct pushes to `main`. No force-push. No self-approval.
- CI secrets are scoped per job, never exposed to pull-request builds from forks, and never printed.
- The release pipeline runs on ephemeral, isolated runners with no access to production infrastructure credentials.
- Secret scanning (`gitleaks`) on every push and as a pre-commit hook, with a repository-specific ruleset.
- Production vault data is **never** copied into development or staging. Test fixtures are synthetic and generated.

---

### 7. What is deliberately not done

| Not done | Why |
|---|---|
| Silent background auto-update | The user must know when the code holding their keys changes. Updates are prompted, with release notes. |
| Delta/binary patching in v1 | Patch application is additional parsing of attacker-influenced input for a bandwidth saving that does not matter at this size. |
| Third-party crash reporting SDK | It would need to run in the same process as the keys. Crash reporting is local-first, redacted in Rust, opt-in, and shows the payload before sending. |
| Remote feature flags | A server-controlled switch that alters client security behaviour is a server-controlled backdoor. |
| Remote configuration of cryptographic parameters | Parameters come from the pinned spec and the vault's own AAD-bound metadata, never from a live server response. |



<div style="page-break-after: always"></div>

# Part XI. Server and Infrastructure Security

---

The server is deliberately the least interesting component: it authenticates, orders, stores and audits. It holds no key and can decrypt nothing. It is hardened anyway, because it can still attack availability, authentication and integrity (adversary A3 in **Part I**).

---

### 1. Topology

```
                      Internet
                         │  443 only (80 redirects)
                ┌────────▼────────┐
                │  Edge / WAF     │  TLS 1.3 termination, HSTS preload, rate limiting, DDoS
                └────────┬────────┘
                ┌────────▼────────┐
                │ Reverse proxy   │  Private network only beyond this point
                └────────┬────────┘
                ┌────────▼────────┐
                │ SNS Vault API   │  Node.js + TypeScript (Fastify), non-root, read-only rootfs
                └───┬─────────┬───┘
       private VPC  │         │  private endpoint, no public bucket policy
             ┌──────▼───┐ ┌───▼──────────────┐
             │PostgreSQL│ │ S3-compatible    │
             │ private  │ │ object storage   │
             └──────────┘ └──────────────────┘
```

Nothing except the edge is reachable from the internet. Verified quarterly by AT-53.

---

### 2. Network

- Only 443 exposed publicly. 80 exists solely to redirect and carries no application routes.
- PostgreSQL and object storage sit on a private network with no public route and no public bucket policy. Access is by private endpoint with IAM-scoped credentials.
- Administrative access via a bastion or an identity-aware proxy, MFA-enforced, no shared accounts, session-recorded.
- SSH: key-only, no password authentication, no root login, non-standard port, `fail2ban` or equivalent, access from the bastion only.
- Egress from the API is **default-deny** with an allowlist. An application server with unrestricted outbound is an SSRF amplifier and an exfiltration path.
- Separate VPCs (not merely separate subnets) for development, staging and production. No peering between production and anything else.

---

### 3. TLS

- TLS 1.3 only; 1.2 permitted temporarily with a modern cipher suite where a client platform requires it, and removed on a published date.
- HSTS with `max-age=63072000; includeSubDomains; preload`, and actually submitted to the preload list.
- Certificate transparency monitored; alerts on unexpected issuance for the domain.
- The **update channel is certificate-pinned** in the client (**Part X** §4). The API channel is not pinned, to avoid bricking clients on rotation; the API's integrity is protected by the signed manifest instead, which is a stronger guarantee than pinning.
- OCSP stapling; strong key exchange; no renegotiation.

---

### 4. Database

- A dedicated least-privilege application role: `SELECT`, `INSERT`, `UPDATE`, `DELETE` on exactly the required tables. **No DDL, no superuser, no `CREATE`, no access to other schemas.** Migrations run as a separate role from a separate job.
- Encryption at rest at the volume level. This protects against media theft; it is not the vault's confidentiality control and must never be described as such.
- Parameterized queries or a reviewed ORM. String-concatenated SQL is a build-breaking defect.
- Row-level authorization enforced in the application on every object access, and additionally by RLS policies keyed on the authenticated account where the ORM permits it. Defence in depth, because IDOR is the single most common real-world failure in this class of product.
- The `manifest_counter` monotonicity constraint is a **database constraint**, not application logic (**Part IV** §5).
- Connection pooling with per-request account context; no long-lived superuser connections.
- Automated backups, encrypted, restore-tested quarterly.
- No production data in development or staging, ever. Fixtures are synthetic.

---

### 5. Application

- Runs as a non-root user in a container with a read-only root filesystem, no capabilities, `no-new-privileges`, and a seccomp profile.
- Schema validation with Zod at every trust boundary: request bodies, query parameters, path parameters, headers that influence behaviour, and every response body from an external service.
- Strict per-object authorization checked on **every** access — never inferred from a client-supplied identifier, never from a JWT claim.
- Uniform 404 for both "not found" and "not yours". No existence oracle, no timing difference beyond noise.
- CSRF protection on all state-changing endpoints.
- Security headers: CSP, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy` denying everything unused, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`.
- Upload handling: size limits enforced before buffering, content-type never trusted from the client, objects stored under server-generated identifiers only, and no path component ever derived from client input.
- SSRF: no user-controlled outbound requests exist by design. The egress allowlist is the backstop.
- Rate limiting per account and per IP, with the limits in **Part III** §2.
- Graceful failure: an error response never contains a stack trace, a query, an internal hostname, or a dependency version.

---

### 6. Secrets

- Held in a managed secret store (cloud KMS or Vault), injected at runtime, never in images, never in environment files committed anywhere, never in CI logs.
- Rotated on a schedule and immediately on any suspicion.
- Scoped per service. The API's database credential cannot read backups; the backup job cannot write to production tables.
- `gitleaks` on every push and as a pre-commit hook.
- Structured-logging allowlist (**Part VI** §6): fields must be declared loggable, and anything undeclared is dropped rather than serialized. This is what stops a secret reaching logs via an object spread.

---

### 7. Administration

**There is no administrative feature that decrypts or displays vault contents, and no code path by which one could be added without changing the cryptographic architecture.** An administrator can suspend an account, revoke sessions, read audit events, and manage infrastructure. That is the whole set.

- Admin authentication: passkeys with hardware authenticators, no password fallback.
- Every admin action audited to an append-only store the admin role cannot modify.
- Least-privilege admin roles; no standing production access. Elevation is time-bound, justified, and approved by a second person.
- Support troubleshooting works from metadata and audit events. A support process that asks a user for their master passphrase is a security incident, and the support documentation says so in those words.

---

### 8. Monitoring

Alert on:

- Authentication failure spikes, per account and globally.
- `wrapped_vek_recovery` fetches (always — this is a rare, high-signal event).
- Manifest counter anomalies and rejected pushes.
- Database connection attempts from unexpected sources.
- Egress denied by the allowlist.
- Configuration drift on firewall rules and bucket policies.
- Certificate transparency entries for the domain.
- Unusual object-storage read volume for a single account.

Logs and metrics are subject to the same prohibited-content rules as the application (**Part VI** §6). An observability pipeline that captures request bodies is a vault leak with a dashboard.

---

### 9. Availability

Availability is not a confidentiality property, and the client is local-first precisely so that a server outage is an inconvenience rather than a loss of access.

- The client operates fully offline against its local encrypted store.
- Sync resumes on reconnect with full verification (**Part IV** §3).
- Server outages never block unlock, read, search, edit or document viewing of already-synced content.
- Documented RTO/RPO for the service, with the explicit note that a user holding a current local vault and a current backup is not dependent on either.



<div style="page-break-after: always"></div>

# Part XII. Data Model

---

Every column below is either ciphertext or non-secret structural data. There is no column anywhere in this schema that could hold a password, a document, a filename, or a key.

---

### 1. Tables

```sql
-- Account identity -----------------------------------------------------------
users (
  id            uuid primary key,          -- UUIDv7
  status        text not null,             -- active | suspended | deleted
  region        text not null,             -- data residency pin
  created_at    timestamptz not null,
  deleted_at    timestamptz
);

-- WebAuthn / passkeys --------------------------------------------------------
authenticators (
  id              uuid primary key,
  user_id         uuid not null references users(id) on delete cascade,
  credential_id   bytea not null unique,
  public_key      bytea not null,
  sign_count      bigint not null default 0,
  transports      text[],
  aaguid          bytea,
  created_at      timestamptz not null,
  last_used_at    timestamptz
);

-- Vault configuration --------------------------------------------------------
vaults (
  id                     uuid primary key,
  user_id                uuid not null references users(id) on delete cascade,
  format_version         smallint not null,
  key_generation         smallint not null,      -- bumped on every VEK rotation
  kdf_algorithm          text not null,          -- 'argon2id'
  kdf_memory_kib         integer not null,
  kdf_iterations         integer not null,
  kdf_parallelism        smallint not null,
  salt_kdf               bytea not null,         -- 16 B, not secret
  wrapped_vek            bytea not null,         -- AEAD under KEK,         AAD 0x02
  salt_recovery          bytea not null,         -- 16 B, not secret
  wrapped_vek_recovery   bytea,                  -- AEAD under RecoveryKEK, AAD 0x07
  storage_bytes_used     bigint not null default 0,
  storage_quota_bytes    bigint not null,
  created_at             timestamptz not null,
  updated_at             timestamptz not null
);

-- Trusted devices (authoritative copy lives in the SIGNED MANIFEST) ----------
devices (
  id             uuid primary key,
  user_id        uuid not null references users(id) on delete cascade,
  public_key     bytea not null,          -- Ed25519, 32 B
  platform       text not null,           -- 'windows' | 'macos' | 'linux' | 'ios' | 'android'
  created_at     timestamptz not null,
  last_seen_at   timestamptz,
  revoked_at     timestamptz
  -- NOTE: no device_name column. Device names are USER DATA and live encrypted
  -- inside the signed manifest roster. This table is a transport convenience;
  -- clients trust the manifest, never this table.
);

-- Encrypted records ----------------------------------------------------------
vault_records (
  id              uuid primary key,          -- record_id, bound into AAD 0x01
  vault_id        uuid not null references vaults(id) on delete cascade,
  revision        bigint not null,           -- bound into AAD 0x01
  key_generation  smallint not null,
  cipher_id       smallint not null,         -- 1 = XChaCha20-Poly1305
  nonce           bytea not null,            -- 24 B
  ciphertext      bytea not null,            -- padded plaintext + tag
  content_hash    bytea not null,            -- BLAKE3-256, must match the manifest leaf
  is_tombstone    boolean not null default false,
  author_device   uuid references devices(id),
  created_at      timestamptz not null,
  updated_at      timestamptz not null,
  unique (vault_id, id, revision)
);

-- Encrypted documents --------------------------------------------------------
vault_files (
  id                   uuid primary key,     -- file_id, bound into AAD 0x03/0x04
  vault_id             uuid not null references vaults(id) on delete cascade,
  revision             bigint not null,
  key_generation       smallint not null,
  header               bytea not null,       -- sns-file/1 header incl. wrapped_fck + enc. metadata
  storage_reference    text not null,        -- opaque object key, no user-derived component
  ciphertext_bytes     bigint not null,      -- padded size; the true size is inside the header
  chunk_count          integer not null,
  body_hash            bytea not null,       -- BLAKE3-256 of the ciphertext body
  content_hash         bytea not null,       -- manifest leaf hash
  is_tombstone         boolean not null default false,
  unreferenced_since   timestamptz,          -- drives the orphan sweeper
  author_device        uuid references devices(id),
  created_at           timestamptz not null,
  updated_at           timestamptz not null,
  unique (vault_id, id, revision)
);

-- Encrypted search index shards ---------------------------------------------
index_shards (
  id              uuid primary key,
  vault_id        uuid not null references vaults(id) on delete cascade,
  revision        bigint not null,
  key_generation  smallint not null,
  nonce           bytea not null,
  ciphertext      bytea not null,            -- AAD 0x08
  content_hash    bytea not null,
  updated_at      timestamptz not null
);

-- Signed manifests — the integrity backbone ---------------------------------
manifests (
  vault_id          uuid not null references vaults(id) on delete cascade,
  manifest_counter  bigint not null,
  envelope          bytea not null,          -- canonical CBOR manifest
  signature         bytea not null,          -- Ed25519 under VaultSigningKey
  envelope_hash     bytea not null,          -- BLAKE3-256 of the envelope
  prev_hash         bytea not null,
  merkle_root       bytea not null,
  author_device     uuid references devices(id),
  created_at        timestamptz not null,
  primary key (vault_id, manifest_counter)
);
-- Monotonicity is a DATABASE constraint, not application logic:
create or replace function assert_manifest_monotonic() returns trigger as $$
begin
  if exists (select 1 from manifests
             where vault_id = new.vault_id and manifest_counter >= new.manifest_counter) then
    raise exception 'manifest_counter must be strictly increasing';
  end if;
  return new;
end $$ language plpgsql;
create trigger manifests_monotonic before insert on manifests
  for each row execute function assert_manifest_monotonic();

-- Cross-device fork detection ------------------------------------------------
head_attestations (
  vault_id          uuid not null references vaults(id) on delete cascade,
  device_id         uuid not null references devices(id) on delete cascade,
  manifest_counter  bigint not null,
  envelope_hash     bytea not null,
  signature         bytea not null,          -- Ed25519 under the device key
  attested_at       timestamptz not null,
  primary key (vault_id, device_id)
);

-- Sync operation log (replay protection) ------------------------------------
sync_operations (
  id                uuid primary key,        -- client-generated operation_id, UUIDv7
  vault_id          uuid not null references vaults(id) on delete cascade,
  device_id         uuid not null references devices(id),
  manifest_counter  bigint not null,
  object_count      integer not null,
  created_at        timestamptz not null
);

-- Security events — never secrets --------------------------------------------
audit_events (
  id            uuid primary key,
  user_id       uuid not null references users(id) on delete cascade,
  device_id     uuid references devices(id),
  event_type    text not null,
  ip_prefix     inet,                        -- truncated to /24 or /48
  user_agent_class text,                     -- coarse class only
  created_at    timestamptz not null
);
-- append-only: no UPDATE or DELETE grant for the application role
```

---

### 2. The rules this schema encodes

1. **No plaintext column exists** for any password, username, title, URL, note, custom field, filename, MIME type, folder name, tag name, device name, or document body.
2. **No key column exists** for the master password, MK, KEK, VEK, any subkey, any FCK, or the recovery key. `wrapped_vek` and `wrapped_vek_recovery` are ciphertext the server cannot open.
3. `devices` deliberately has **no `device_name`**. Device names are user data. The authoritative, name-bearing roster is the signed manifest.
4. `manifests` is not a cache. It is the integrity record, and its monotonicity is enforced by a database trigger so that even a buggy or malicious application layer cannot roll it back silently.
5. Tombstones are rows, not missing rows. A deletion is a positive signed assertion.
6. `storage_reference` is server-generated and opaque. No component of it derives from user input.
7. Every ciphertext column has a sibling `content_hash` that must match the corresponding manifest Merkle leaf. A mismatch is an integrity failure, not a repairable inconsistency.

---

### 3. Indexes and operational notes

```sql
create index on vault_records (vault_id, updated_at)   where not is_tombstone;
create index on vault_files   (vault_id, updated_at)   where not is_tombstone;
create index on vault_files   (unreferenced_since)     where unreferenced_since is not null;
create index on audit_events  (user_id, created_at desc);
create index on manifests     (vault_id, manifest_counter desc);
create index on authenticators(credential_id);
```

- Partitioning: `audit_events` by month; `vault_records` and `vault_files` by `vault_id` hash once a single instance exceeds practical limits.
- The orphan sweeper deletes only objects whose `unreferenced_since` predates the retention window **and** which appear in no manifest within that window (**Part VII** §6).
- The application role holds no `DELETE` on `audit_events` and no DDL anywhere (**Part XI** §4).



<div style="page-break-after: always"></div>

# Part XIII. API Specification

---

The API operates exclusively on ciphertext and on authenticated account/device context. **No endpoint accepts plaintext vault data, and no endpoint can return it.**

---

### 1. Conventions

- Base: `https://api.<domain>/v1`
- Authentication: opaque session cookie (`__Host-sns_session`), plus a device assertion header `X-SNS-Device-Sig` on every write.
- Bodies: canonical CBOR (`application/cbor`) for vault objects, JSON for account operations.
- Every request and response is Zod-validated at the boundary.
- **Object ids have exactly one spelling: a canonical lowercase hyphenated UUID.** The id itself is
  16 raw bytes and it is those bytes the AAD binds, but every boundary that renders it as text —
  the API, the database, the client's local storage keys — MUST use the same form. A second
  spelling does not cause an error; it causes an object to be stored under one name and looked up
  under another.
- Errors: `{ code, message }` with a stable `code`. The message never contains a stack trace, a query, an internal hostname, or a dependency version.
- "Not found" and "not yours" both return **404** with an identical body and comparable timing.
- Idempotency: every write carries `Idempotency-Key` (UUIDv7).

---

### 2. Endpoints

#### Authentication

| Method | Path | Purpose | Plaintext vault? |
|---|---|---|---|
| `POST` | `/auth/register/options` | WebAuthn creation options | No |
| `POST` | `/auth/register/verify` | Complete registration | No |
| `POST` | `/auth/login/options` | WebAuthn request options | No |
| `POST` | `/auth/login/verify` | Complete assertion, issue session | No |
| `POST` | `/auth/logout` | Invalidate this session | No |
| `POST` | `/auth/logout-all` | Invalidate every session | No |
| `GET` | `/auth/session` | Current session state | No |

#### Vault key material

| Method | Path | Purpose | Notes |
|---|---|---|---|
| `GET` | `/vault` | Vault config: `format_version`, `key_generation`, KDF params, `salt_kdf`, `wrapped_vek` | Rate-limited 20/h, audited |
| `POST` | `/vault` | Create vault (first device) | Rejects KDF params below the floor |
| `PUT` | `/vault/wrapped-key` | Replace `wrapped_vek` after a passphrase change or rotation | Requires a matching manifest push |
| `GET` | `/vault/recovery-blob` | `wrapped_vek_recovery` + `salt_recovery` | **5/day, audited, pushes a notification to every device** |
| `PUT` | `/vault/recovery-blob` | Replace after recovery-key rotation | |

The server cannot open any of these blobs. It stores and rate-limits them.

#### Devices

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/devices` | List device public keys, platforms, status. **No names — names are in the manifest** |
| `POST` | `/devices/enrol` | Submit `pubkey`, `platform`, `session_nonce`; returns a pending enrolment id |
| `GET` | `/devices/enrol/pending` | Existing device polls for pending enrolments |
| `POST` | `/devices/enrol/:id/resolve` | Approve or reject. Approval must be accompanied by a manifest push containing the updated roster |
| `DELETE` | `/devices/:id` | Revoke. Kills sessions; the roster change still arrives via the manifest |

The server's device list is a **transport convenience**. Clients derive trust from the signed manifest roster only (**Part III** §4).

#### Sync

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/vault/sync?since=<counter>` | Returns `{ manifest_envelope, signature, changed_objects[], attestations[] }` |
| `POST` | `/vault/sync` | Push `{ manifest_envelope, signature, new_objects[], operation_id }`. `409` on a stale counter, `412` on a roster rejection |
| `POST` | `/vault/attest` | Publish a signed head attestation |
| `GET` | `/vault/attestations` | Every device's latest attestation, for fork detection |

Server-side invariants on push:
- `manifest_counter` strictly increasing (database trigger, **Part XII** §1).
- `prev_hash` matches the stored head.
- Device signature verifies against the roster the server holds (a filter; the client's own verification is authoritative).
- The manifest and its objects commit in one transaction. A manifest never references an object the server does not hold.

#### Documents

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/files` | Begin an upload: header, `chunk_count`, expected total bytes. Returns `file_id` + upload URLs |
| `PUT` | `/files/:id/chunks/:index` | Upload one encrypted chunk. Idempotent on `(file_id, revision, index, blake3)` |
| `POST` | `/files/:id/commit` | Finalize. The file becomes manifest-referenceable only after this |
| `GET` | `/files/:id/header` | Encrypted header |
| `GET` | `/files/:id/body` | Ciphertext body; supports `Range` for chunked streaming |
| `DELETE` | `/files/:id` | Marks unreferenced. Actual deletion follows the retention window |

- Server-enforced maximum: 2 GiB per file, quota checked at commit.
- `Content-Type` from the client is never trusted and never echoed.
- Object keys are server-generated; no path component derives from client input.

#### Audit

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/audit?since=&limit=` | The account's own security events |

#### Account

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/account/export` | GDPR access export: all class S and A data, plus the user's ciphertext |
| `DELETE` | `/account` | Hard delete. Confirmation required; backups age out within the disclosed window |

---

### 3. Authorization

Checked on **every** request, in this order:

```
1. Valid session → user_id
2. Valid device signature → device_id, and the device is non-revoked
3. The requested object belongs to a vault owned by user_id  (never inferred from the request)
4. Row-level policy enforced additionally in the database where the ORM allows
5. Otherwise: 404, uniform body, comparable timing
```

An authorization decision is never taken from a client-supplied identifier, a JWT claim, or a header. IDOR is the most common real-world failure in this product class; AT-46 sweeps for it on every commit.

---

### 4. What no endpoint does

- Accept a master password, a key, or any plaintext vault field.
- Return decrypted content.
- Perform a search on vault content.
- Fetch a URL supplied by the client (no SSRF surface exists by design).
- Email, SMS or otherwise transmit a recovery key.
- Expose an administrative read of vault contents. No such route exists, at any privilege level.

---

### 5. Versioning

- The path carries the major version. Breaking changes require `/v2` and a published deprecation window.
- `format_version` of vault objects is independent of the API version; the API transports whatever the client produces and does not interpret it.
- The client sends `X-SNS-Client-Version`. The server may refuse versions below a published floor with `426 Upgrade Required` — used for security-critical client fixes, never for feature gating.



<div style="page-break-after: always"></div>

# Part XIV. Security Acceptance Tests

---

Every test here is **executable and automated** unless marked `[manual]`. A failing test blocks release. These are the falsifiable claims of the product — if one cannot be tested, the corresponding claim is removed from the marketing.

Test IDs are referenced from the threat matrix in **Part I** §5.

---

### A. Storage and transport confidentiality

| ID | Test | Pass criterion |
|---|---|---|
| AT-01 | Full `pg_dump` of a populated production-shaped database, grepped for known plaintext canaries seeded into every field type | Zero hits. Test canaries are high-entropy markers, searched raw, base64, hex and UTF-16 |
| AT-02 | Full object-storage export, same canary sweep, plus entropy analysis of stored blobs | Zero hits; blob entropy consistent with ciphertext |
| AT-03 | Full-traffic capture of vault creation, unlock, sync, document upload and download; TLS decrypted at the client | Master passphrase, MK, KEK, VEK, any subkey, any FCK and the recovery key appear **zero** times |
| AT-04 | Filesystem image of the server, swept for the same canaries and for key-shaped 32-byte high-entropy values cross-referenced against client-held keys | Zero hits |
| AT-05 | Argon2id cost benchmark on the reference target device | ≥ 0.5 s per derivation at the shipped default profile |
| AT-06 | Server returns `wrapped_vek` with KDF parameters below the floor, and separately with parameters altered but the AEAD tag recomputed by an attacker who does not hold the KEK | Client rejects on the floor check; tampered params fail AAD authentication |

### B. AEAD correctness

| ID | Test | Pass criterion |
|---|---|---|
| AT-07 | Flip each bit of a record ciphertext, tag and nonce in turn | Every variant fails authentication; no plaintext is ever returned |
| AT-08 | **Substitution:** serve record B's complete, validly-authenticated envelope in response to a request for record A | Decryption fails — the AAD binds `record_id` |
| AT-09 | **Rollback:** serve revision 3's valid envelope when the client expects revision 9 | Decryption fails — the AAD binds `revision` |
| AT-10 | **Withholding:** omit a live record from a sync response and from the manifest | Verification V10 fails; sync halts; the integrity warning names the check |
| AT-11 | **Fork:** two clients, a server serving divergent chains at the same `manifest_counter` | F1 violation detected on the next cross-sync; both clients fail closed |
| AT-12 | **Truncation:** drop the final chunk of a 40-chunk file; separately, mark chunk 38 as final | Decryption fails in both cases — the final flag is in the nonce and the AAD |
| AT-13 | **Reordering:** swap chunks 12 and 13 | Decryption fails — the counter is in the nonce and the AAD |
| AT-14 | **Rogue device:** server injects a device into the roster it serves | Manifest signature verification fails; V7/V8 reject; the device cannot write |
| AT-34 | Known-answer vectors for XChaCha20-Poly1305, Argon2id, HKDF-SHA-256, Ed25519 and BLAKE3 | All official test vectors pass |
| AT-35 | Nonce uniqueness: 10⁷ encryptions, collect all nonces | Zero collisions; nonce source is the OS CSPRNG |
| AT-36 | Canonical CBOR round-trip and cross-device hash stability | Identical bytes and identical BLAKE3 leaf on every platform |
| AT-37 | Key-wrapping round-trip across every rotation path; wrong KEK, wrong RecoveryKEK, wrong generation | Correct key unwraps; every wrong key fails cleanly |
| AT-38 | Format-version migration against stored fixtures of every historical version | Every fixture migrates and round-trips |

### C. Metadata

| ID | Test | Pass criterion |
|---|---|---|
| AT-15 | Upload documents with distinctive filenames, MIME types, folder names, tags and device names; sweep the database, object store and all request bodies | None appear in plaintext anywhere |
| AT-16 | Upload 200 files of known distinct sizes; measure stored ciphertext sizes | Sizes collapse into Padmé buckets; distinct inputs share buckets; overhead ≤ 12% |
| AT-39 | Static analysis of the client for outbound network destinations | Only the API host and the pinned update host; no CDN, no font host, no analytics, no favicon fetch |
| AT-40 | Log sweep across client and server, all levels, with a fully populated vault exercised end to end | Zero occurrences of any item on the prohibited list in **Part VI** §6 |

### D. Client

| ID | Test | Pass criterion |
|---|---|---|
| AT-17 | Open a document in-app, then via external-open; snapshot the filesystem before, during and after; then lock | In-app: no plaintext on disk at any point. External: plaintext exists only in the tracked temp directory, and is gone after every reaping trigger |
| AT-20 | Lock triggers: idle, manual, OS lock, sleep, screensaver, suspend, exit, simulated crash | Every trigger reaches LOCKED; keys zeroized in every case including the crash path |
| AT-22 | `[manual]` Revoke-and-rotate flow | The UI states that the revoked device retains prior plaintext, and presents the affected-credential checklist |
| AT-23 | Copy a password on Windows, then inspect Win+V history and the cloud clipboard; repeat on macOS and Linux | Not present in clipboard history; cleared at the configured interval; cleared on lock; a later unrelated copy is not clobbered |
| AT-24 | Force a crash with the vault unlocked; inspect any dump, then scan the swap/pagefile and hibernation image | No dump produced, or a dump with no key material; key-shaped values absent from the scanned regions |
| AT-25 | Instrument the Tauri IPC boundary and record every value crossing it during a full session | No key material; no whole-vault payload; only individually-requested rendered fields |
| AT-41 | Local unlock backoff: 30 wrong passphrases, with app restarts and system clock rollback between attempts | Backoff escalates per schedule and survives restart and clock manipulation |
| AT-42 | Locked vault: attempt to read record data through every UI path, the IPC surface and the local database file | No plaintext obtainable |
| AT-43 | Fuzz the CBOR envelope parser, STREAM reader, backup container parser and manifest verifier, 24 h each | Zero crashes, zero hangs, zero memory errors |
| AT-44 | Feed a malicious PDF, SVG, image and Office file to the preview and extraction pipeline | Contained in the sandboxed worker; no network egress; no client crash; clean "preview unavailable" |
| AT-45 | Verify binary mitigations on every shipped artifact | CFG/RELRO/BIND_NOW/PIE/NX/stack-protector all present; macOS hardened runtime and notarization valid |

### E. Authentication, authorization, sync

| ID | Test | Pass criterion |
|---|---|---|
| AT-19 | Passkey registration and assertion; session rotation; replay of a captured assertion; sign-counter regression | Replay rejected; rotation occurs at every specified point; regression raises an event |
| AT-21 | Revoked device attempts sync, and attempts to publish a manifest | Server denies; other clients reject its signature via the roster |
| AT-46 | IDOR sweep: every object endpoint accessed with another account's identifiers, and with another vault's identifiers | Uniform 404; no existence oracle; no timing difference beyond noise |
| AT-47 | Replay a push with a reused `operation_id`, and with a stale `manifest_counter` | Both rejected |
| AT-48 | Offline edit on two devices, then reconnect both | Conflict surfaced to the user; no silent merge; no data loss on either side |
| AT-49 | Rate limits on assertion, `wrapped_vek`, `wrapped_vek_recovery` and device registration | Enforced per account; audit events emitted |
| AT-50 | `[manual]` SAS device-approval ceremony with a server substituting its own public key | The SAS differs between screens; the documented flow leads the user to abort |

### F. Recovery and backup

| ID | Test | Pass criterion |
|---|---|---|
| AT-31 | Recovery-key flow end to end; and separately, an attempt to unwrap with a wrong recovery key | Correct key recovers; wrong key fails locally; the server never sees either; VEK rotation is forced; the roster resets; all devices are notified |
| AT-32 | Backup container sweep for plaintext canaries; restore with the correct passphrase, a wrong passphrase, and a corrupted container | No plaintext; correct restore succeeds; wrong passphrase fails cleanly; corruption is detected by the Merkle check before any restore |
| AT-33 | `[manual]` Quarterly restore drill from the oldest retained generation onto a clean machine | Full vault recovered; the drill date is recorded and surfaced in settings |
| AT-51 | Post-rotation backup handling | The client prompts to re-create backups and to destroy pre-rotation ones; the outstanding state persists until confirmed |
| AT-52 | Restore a backup whose `key_generation` is older than the account's current one | The rollback is surfaced explicitly and requires a choice; it never happens silently |

### G. Server, infrastructure, supply chain

| ID | Test | Pass criterion |
|---|---|---|
| AT-18 | External TLS scan; HSTS preload status; certificate pinning on the update channel | TLS 1.3, A+ grade, HSTS preloaded, pinning verified by a MITM attempt |
| AT-26 | Dependency audit, licence check, duplicate-crypto-crate check, SBOM generation | All gates pass; SBOM produced and signed |
| AT-27 | Update client offered: an unsigned artifact, a wrongly-signed artifact, a valid older version, and a revoked version | All four rejected; each produces a clear, non-dismissable error |
| AT-28 | Automated and manual web-security suite: XSS, CSRF, SQLi, SSRF, path traversal, upload handling, CSP validation | No findings above informational |
| AT-29 | `[manual]` Attempt, as a full database and infrastructure administrator, to read any user's vault | No path exists; every admin action is audited |
| AT-30 | `[manual]` Produce, as the operator, everything available about one account | Matches **Part XV** exactly; contains no plaintext |
| AT-53 | External port scan of the production environment | Only 443 (and 80 for redirect) reachable. PostgreSQL, object storage and admin interfaces unreachable from the public internet |
| AT-54 | Application database role attempts DDL, superuser operations and cross-schema access | All denied by least-privilege grants |

---

### H. Step-up authentication and guarded items

AT-55 through AT-64 are specified in the step-up and guarded-items document and are gated here with the rest.

---

### Release gates

| Gate | Requirement |
|---|---|
| **Every commit** | AT-07 through AT-13, AT-35 through AT-38, AT-40, AT-46, AT-47, AT-54 |
| **Every release candidate** | Every automated test in this document |
| **Before the first real-credential release** | Every test including `[manual]`, plus every item in **ROADMAP_AND_PHASES.md** |
| **Quarterly** | AT-33 restore drill, AT-53 port scan, AT-26 dependency audit, fuzz corpus refresh |
| **Annually** | Independent cryptographic review, penetration test, threat-model re-review |



<div style="page-break-after: always"></div>

# Part XV. Compliance Posture and Data Map

---

This document states, as engineering facts, what data exists, where, and what the operator can and cannot produce. It is written so that a privacy assessment, a due-diligence questionnaire, or a response to legal process can be answered from evidence rather than from belief.

**It is not legal advice.** It is the technical input a lawyer needs in order to give some.

---

### 1. Data map — everything the operator holds

| Data | Location | Form | Operator can read? | Retention |
|---|---|---|---|---|
| Account identifier | PostgreSQL | Plaintext | Yes | Life of account + 30 d |
| Passkey credential records (credential ID, public key, sign counter) | PostgreSQL | Plaintext | Yes | Life of account |
| Session records | PostgreSQL / cache | Plaintext | Yes | 14 d max |
| `wrapped_vek`, `wrapped_vek_recovery` | PostgreSQL | Ciphertext | **No** | Life of vault |
| KDF parameters, `salt_kdf`, `salt_recovery` | PostgreSQL | Plaintext (not secret) | Yes | Life of vault |
| Record envelopes | PostgreSQL | Ciphertext | **No** | Life of record + tombstone window |
| Document bodies | Object storage | Ciphertext | **No** | Life of file + 30 d |
| File headers and metadata | Object storage | Ciphertext | **No** | With the file |
| Search index shards | PostgreSQL / object storage | Ciphertext | **No** | Life of vault |
| Signed manifests and head attestations | PostgreSQL | Signed; roster names encrypted | Structure only | Rolling window |
| Device public keys, platform strings | PostgreSQL | Plaintext | Yes | Until revoked + 90 d |
| Device *names* | Inside the signed manifest | Ciphertext | **No** | With the roster |
| Object identifiers, revisions, sizes, timestamps | PostgreSQL | Plaintext | Yes | Life of object |
| Audit events | PostgreSQL | Plaintext, no secrets | Yes | 12 months |
| Truncated source IP (/24, /48) in audit events | PostgreSQL | Plaintext | Yes | 12 months |
| Billing records | Billing processor | Plaintext | Yes | Per tax law |
| Backups of all the above | Backup storage | Encrypted at rest; user vault data remains client-encrypted | Same as source | 90 d rolling |

#### What the operator cannot produce, at any price, under any order

Passwords · usernames · titles · URLs · notes · custom fields · TOTP seeds · document contents · filenames · MIME types · folder names · tag names · device names · search index contents · the master passphrase · the VEK · the recovery key.

Not "will not". **Cannot** — the keys do not exist on the operator's side. This is verified by acceptance tests AT-01 through AT-04 and AT-30.

#### What the operator can produce

Account identifier, authentication history, device inventory (public keys and platforms), object counts and padded sizes, sync timestamps, audit events, and the ciphertext itself. Ciphertext without the key is, as a practical matter, not disclosure of content — but that characterization is a legal question, not an engineering one, and the data map exists so it can be argued from facts.

---

### 2. GDPR / UK GDPR / India DPDP Act posture

| Obligation | How it is met |
|---|---|
| Lawful basis | Contract performance for service data; consent for anything optional (breach checking, crash reports) |
| Data minimization | Class S and A in **Part VI** is the complete set of plaintext the service holds; nothing is collected "in case" |
| Purpose limitation | No secondary use. No analytics on vault data. No training on user data. No profiling |
| Right of access (Art. 15 / DPDP s.11) | Self-service export: all class S and A data as JSON, plus the user's ciphertext. The export states plainly that only the user can decrypt the ciphertext |
| Right to erasure (Art. 17 / DPDP s.12) | Self-service account deletion: hard-deletes records, objects, manifests and devices; audit events retained only as long as a legal basis exists, then deleted. Backups age out within 90 days, and that window is disclosed |
| Right to portability (Art. 20) | Encrypted `sns-backup/1` container, plus a documented plaintext export the user performs client-side (**Part V** §6) |
| Right to rectification | The user holds the keys; the operator structurally cannot rectify content |
| Security of processing (Art. 32) | This entire specification set |
| Breach notification (Art. 33/34, DPDP s.8(6)) | Procedure in §4 below. A database compromise discloses ciphertext, which materially affects the risk assessment — but it is assessed, not assumed away |
| DPIA | Required and maintained; a vault holding professional-privilege documents is high-risk processing by any reading |
| Records of processing (Art. 30) | This data map is the technical half |
| International transfers | Data residency is a deployment choice; the region is disclosed per account and pinned |
| Processor obligations | If deployed for an organization, the operator is a processor for vault content it cannot read — the DPA must say so precisely |

**Encryption is not an exemption.** Art. 34(3)(a) allows that strong encryption may remove the obligation to notify *data subjects*, but the obligation to notify the *supervisory authority* remains, and the assessment must be documented rather than asserted.

---

### 3. Legal-practice requirements

Relevant because this vault is intended to hold client documents. These are product requirements; they do not alter the cryptographic design.

| Requirement | Implementation |
|---|---|
| Matter scoping | Folders carry an encrypted `matter_id`; access and retention policy attach at that level |
| Conflicts / ethical walls | Per-matter access control when multi-user sharing ships (Phase 6). **Until then, a single-user vault has no wall, and that must be stated to any firm evaluating it** |
| Retention schedules | Per-matter retention in encrypted metadata; enforced client-side; the server's 30-day orphan window is the backstop, never the policy |
| Legal hold | A hold flag in encrypted metadata suspends the version sweeper and the orphan collector for held objects. Client-enforced, because the server must not learn which matters are held |
| Access records | Client-side access log per document (who opened what, when), stored as an encrypted object, syncing like any other. The server cannot read it |
| Privilege | Content is inaccessible to the operator by construction, which is the strongest available technical support for a privilege claim. Whether that suffices is jurisdiction-specific and is a question for counsel |
| Data residency | Per-account region pinning; documented and enforced at the storage layer |
| Client confidentiality on device loss | Revoke + mandatory VEK rotation, plus the explicit statement that prior plaintext is not recalled (**Part III** §5) |

#### Stated limitations for any firm evaluating this

1. No server-side malware scanning of stored documents is possible. Client-side controls only (**Part VII** §5).
2. No operator-assisted recovery. If a user loses both the passphrase and the recovery key, the firm's documents are gone. Organization deployments need a *documented human process* for key custody — and any such custody is itself a confidentiality decision, not a feature the product provides.
3. No multi-user sharing, no ethical walls, and no supervisory access until Phase 6.
4. The operator can see activity metadata (object counts, sizes, sync timing) even though it cannot see content. **Part VI** §3 enumerates this.

---

### 4. Breach response

```
0–1 h    Contain. Rotate infrastructure credentials. Preserve forensic evidence before remediation.
1–24 h   Determine scope from the data map. The question is which class of data was exposed:
           class A/S (plaintext metadata)  → notifiable, with a risk assessment
           ciphertext only                 → assessed against Art. 34(3)(a); documented either way
           client compromise / malicious update → assume key exfiltration; treat as full exposure
24–72 h  Notify the supervisory authority (Art. 33 / DPDP). Notify data subjects where required.
         In-app notice regardless — users of a vault are told when their vault's operator is breached.
72 h+    Public advisory. If client-side keys could have been exposed, the guidance is unambiguous:
         rotate the VEK, change the master passphrase, generate a new recovery key, and change the
         credentials stored in the vault.
2 weeks  Published post-mortem.
```

The distinction in the 1–24 h step is the whole point of the architecture, and it must be defensible with evidence (AT-01 through AT-04), not asserted.

---

### 5. Certification path

Not claimed until earned, and never claimed as a substitute for the independent cryptographic review in **ROADMAP_AND_PHASES.md**.

| Target | Prerequisite | Phase |
|---|---|---|
| Independent cryptographic review | Phase 1–4 complete, spec frozen | Before any real-credential use |
| Independent penetration test | Phase 3 complete | Before general availability |
| SOC 2 Type I → Type II | 6 months of operating evidence | Post-GA, if selling to organizations |
| ISO 27001 | Management system in place | Post-GA, if required by buyers |
| Public bug bounty | After the first independent review closes | Post-GA |

A certification attests to process. It does not attest that the cryptography is correct. The cryptographic review is the one that matters here, and it comes first.



<div style="page-break-after: always"></div>

# Part XVI. Adversary Testing Program

---

The acceptance tests in Part XIV verify that controls we *thought of* work. This document defines the function that looks for the ones we did not think of: a standing red team that attacks each level of the build ladder before it is allowed to close.

---

### 1. Why a generic pentest agent is not enough

The market has plenty of autonomous pentest agents, and they are genuinely useful — for the layer they target. Almost all of them target networks, web applications and Active Directory. SNS Vault's most valuable attack surface is none of those:

| Surface | Share of the product's risk | Generic pentest agent coverage |
|---|---|---|
| Rust cryptographic core (key handling, AEAD, AAD, STREAM) | **High** | Essentially none |
| Sync integrity against a malicious server | **High** | None — requires a protocol-aware harness |
| Client hardening (memory, temp files, clipboard, IPC) | **High** | None |
| Guarded-item protocol | **High** | None |
| Fastify API (authz, IDOR, injection, SSRF) | Medium | **Good** |
| Infrastructure (TLS, ports, database exposure) | Medium | **Good** |
| Supply chain and update channel | Medium | Partial |

So the program is three layers: **purpose-built harnesses** for the parts that matter most, **an in-repo attacker agent** that reasons about the design rather than scanning it, and **off-the-shelf tooling** for the API and infrastructure where those tools are strong.

---

### 2. Layer 1 — Purpose-built harnesses (highest value)

These are ours. Nothing off the shelf does them, and they cover the majority of the risk.

#### Adversarial-server harness — `tests/security/adversarial_server/`

A malicious server implementation that speaks the real protocol and lies in every way the design must survive. Runs in CI on every commit from L6 onward.

Attack modes, each an independent test:
`substitute` · `rollback` · `withhold` · `fork` · `truncate_file` · `reorder_chunks` · `downgrade_kdf` · `inject_device` · `forge_roster` · `replay_manifest` · `suppress_attestation` · `stale_head` · `strip_tombstone` · `swap_generation` · `relay_forge` (guarded items) · `relay_replay`

Every mode must produce a **clean client-side rejection with a named failed check**, never a crash, never a partial accept, never a retry loop.

#### Fuzzing — `tests/fuzz/`

`cargo-fuzz` targets, corpus committed, scheduled long runs in CI:
CBOR envelope parser · STREAM chunk reader · manifest verifier · backup container parser · file header parser · AAD decoder · recovery-key decoder · guarded-item wrap parser.

Zero crashes, zero hangs, zero memory errors. Structure-aware fuzzing (`arbitrary`) for the envelope types.

#### Cryptographic differential testing

- **Project Wycheproof** vectors for every primitive with published coverage — it exists specifically to catch edge-case implementation bugs that known-answer vectors miss.
- Differential testing of our AEAD and KDF wrappers against a second independent implementation (RustCrypto vs libsodium).
- `cargo miri` over `vault_core` to catch undefined behaviour.
- `constant-time` verification (`dudect`-style) on any comparison touching secret material.

#### Leak sweeps

Automated canary sweeps across the database, object store, filesystem, memory, swap, logs and traffic — AT-01 to AT-04, AT-40. High-entropy markers seeded into every field type and searched raw, base64, hex and UTF-16.

---

### 3. Layer 2 — The in-repo attacker agent

An agent defined in the repository, run at every ladder level, that reads the design and the diff and tries to *reason* its way past the controls rather than scan for signatures.

**Definition:** `.claude/agents/vault-breaker.md`
**Invocation:** `/red-team <level>` (command at `.claude/commands/red-team.md`)

Its brief, in short: assume the spec is wrong somewhere. Find the gap between what the spec claims and what the code does. Specific hunting grounds — AAD that gets built from server-supplied values instead of expected context; verification checks that can be skipped on an error path; key material that reaches the JS heap through a debug path; plaintext that reaches disk through a path nobody listed; a lock trigger that does not actually zeroize; a rate limit enforced client-side only.

Findings are severity-ranked and each must come with a concrete failure scenario — inputs, state, and the wrong output. A finding without a reproduction path is a hypothesis, and it is labelled as one.

**A level does not close with an open Critical or High finding**, regardless of acceptance-test status.

#### Also run: `/security-review`

Claude Code's first-party security review ([anthropics/claude-code-security-review](https://github.com/anthropics/claude-code-security-review)) — a `/security-review` slash command plus a GitHub Action that does diff-aware, semantic vulnerability analysis with false-positive filtering. Language-agnostic, so it covers both the Rust core and the TypeScript server.

Wire it as a required PR check:

```yaml
name: Security Review
permissions: { pull-requests: write, contents: read }
on: pull_request
jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 2 }
      - uses: anthropics/claude-code-security-review@main
        with:
          comment-pr: true
          claude-api-key: ${{ secrets.CLAUDE_API_KEY }}
```

**Its own stated limitation matters here:** it is *not hardened against prompt injection*, so it must only run on trusted PRs. Configure the repository to require approval for all external contributors before enabling it. For a vault, a security tool that can be steered by a hostile pull request is itself a supply-chain risk.

---

### 4. Layer 3 — Off-the-shelf offensive tooling

For the API and infrastructure, where these tools are genuinely strong. Used from **L5 onward**, against a dedicated staging environment, never production.

| Tool | Use here | Notes |
|---|---|---|
| [Strix](https://github.com/usestrix/strix) | Autonomous agent that runs code dynamically, explores the app and confirms findings with working PoCs | The PoC-verification step is what makes it worth the noise; it reduces the false-positive tax |
| [pentest-ai-agents](https://github.com/0xSteph/pentest-ai-agents) | 28 Claude Code subagents across recon, web, cloud, payloads, reporting | Drop-in for Claude Code; use the web and cloud agents, ignore the AD and wireless ones |
| [pentest-agents](https://github.com/H-mmer/pentest-agents) | Bug-bounty framework, 48 agents, chain-building orchestrator | Good for exploit-chain reasoning across the API |
| [PentAGI](https://github.com/vxcontrol/pentagi) | Autonomous multi-agent system wrapping 20+ classic tools in sandboxed Docker | Use when you want nmap/sqlmap/ZAP driven by an agent rather than by hand |
| [HexStrike-AI](https://github.com/0x4m4/hexstrike-ai) | MCP server exposing 150+ security tools to an agent | Useful as a tool layer under your own agent |
| [PentestGPT](https://github.com/GreyDGL/PentestGPT) | Interactive LLM-guided pentesting | The original; good for guided manual sessions |
| [Awesome-Offensive-AI-Agentic-Landscape](https://github.com/Yeti-791/Awesome-Offensive-AI-Agentic-Landscape) | Curated index of the whole field | Where to look when this table goes stale |

Plus the conventional tooling these agents wrap, run directly in CI: **OWASP ZAP** (API scan against the OpenAPI schema), **sqlmap**, **nuclei**, **testssl.sh**, **trivy**, **semgrep**, **cargo-audit**, **cargo-deny**, **gitleaks**.

#### Rules for using any of them

1. **Staging only.** Never production, never a colleague's machine, never a real user's vault.
2. **Written authorization** for the target environment, on file, before the first run. Every one of these projects states this requirement; it is not decorative.
3. **Synthetic data only** in the target environment.
4. **No third-party SaaS scanner** gets credentials to an environment holding real vault data.
5. **Egress-controlled runner.** An autonomous offensive agent with unrestricted outbound is a liability.
6. **Findings are triaged by a human** before they enter the backlog. These tools have a real false-positive rate, and a flood of noise trains the team to ignore the channel.

---

### 5. Layer 4 — Humans

No tool replaces these, and the product readiness gate depends on them, not on any agent.

| Activity | When | Why it cannot be automated |
|---|---|---|
| **Independent cryptographic review** | Before L7 REAL data | Protocol-level reasoning about the key hierarchy, AAD, rotation and recovery. No current tool does this |
| **Independent penetration test** | Before L9 | Chained, creative, cross-layer attacks |
| **Public bug bounty** | After L9 opens | Sustained adversarial attention at a scale you cannot hire |
| **Threat-model re-review** | Every trigger in Part I §7 | Judgement about what changed |

---

### 6. When each layer runs

| Level | Harnesses | Attacker agent | Off-the-shelf | Human |
|---|---|---|---|---|
| L1 | Fuzz + Wycheproof + Miri | `/red-team L1` | — | — |
| L2 | + memory/leak sweeps | `/red-team L2` | — | — |
| L3 | + backoff, clipboard, lock sweeps | `/red-team L3` | — | — |
| L4 | + file format fuzz, temp-file sweep, malicious-document corpus | `/red-team L4` | — | — |
| L5 | + traffic and DB canary sweeps | `/red-team L5` | ZAP, nuclei, sqlmap, semgrep, Strix | — |
| L6 | **+ adversarial-server harness (all 16 modes)** | `/red-team L6` | full suite | — |
| L7 | + guarded-item relay attacks, recovery drills | `/red-team L7` | full suite | **Independent crypto review** |
| L8 | + update-channel attacks, revocation drill | `/red-team L8` | + supply-chain scanning | — |
| L9 | all, continuously | on every PR | quarterly | **Pentest + bounty + annual re-review** |

---

### 7. Finding severity

| Severity | Definition | Effect |
|---|---|---|
| **Critical** | Plaintext, a key, or the master passphrase is recoverable by an attacker in the threat model | Ladder level **cannot close**. Stop-ship. Fix before anything else |
| **High** | An integrity guarantee is bypassable, or a documented control is absent or ineffective | Ladder level cannot close |
| **Medium** | Weakens a control without bypassing it; metadata leak beyond what Part VI documents | Fixed before the *next* level closes |
| **Low** | Defence-in-depth gap, unclear error handling, hardening omission | Backlogged with an owner and a date |
| **Informational** | Observation, no current exploit path | Recorded |

Every finding is logged in **ROADMAP_AND_PHASES.md** with: date, level, source (harness / agent / tool / human), severity, reproduction, affected spec part, fix, and the **regression test added** — because a finding without a test is a finding that comes back.

---

### 8. The rule that makes this worth doing

> **A ladder level closes when its acceptance tests pass AND its red-team pass produces no open Critical or High finding.**

Tests prove the controls we designed work. The red team is the only thing that finds the controls we forgot to design. Passing tests alone has never been evidence of security, and treating it as such is how products in this category ship confidently broken.


---

## End of specification

SNS Vault is not primarily a database application. It is a client-side cryptographic system with an encrypted synchronization service.

The decisive security property is simple: the server stores and transports encrypted material but does not possess the secret needed to turn that material into the user's passwords and documents — and it cannot misrepresent what the vault contains without being detected.

*Generated 2026-09-19 from the frozen Phase 0 specification set.*
