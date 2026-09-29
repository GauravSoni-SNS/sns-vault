# SNS Vault

**A local-first, zero-knowledge vault for passwords and documents.**

Version 2.0 · September 2026 · Status: **L6 built (web) — low-value credentials only**

---

## The three documents

| File | What it holds |
|---|---|
| **`README.md`** (this file) | What the product is, how it is built, the architecture, the rules, the honest limitations |
| **`SNS_VAULT_MASTER_SPECIFICATION.md`** | The complete technical and security specification — 16 parts, normative |
| **`src/docs/ROADMAP_AND_PHASES.md`** | The build plan: the L0–L9 ladder, the phase roadmap, the production gate, the findings and dependency logs |

Everything else was folded into these. The master specification is authoritative; where it conflicts with anything, Part II (Cryptographic Specification) wins.

---

## The one-sentence property

> The server stores and transports encrypted material but never possesses the secret that turns that material into the user's passwords or documents — and it cannot lie about what the vault contains without being caught.

The second half of that sentence is what separates this from the ordinary zero-knowledge design. Encryption alone stops a server from *reading* the vault. It does not stop a server from substituting one record for another, serving an old revision, silently dropping a record, or telling two devices two different stories. Those attacks are addressed explicitly, and each one has a test.

---

## What it does

- **Passwords** — title, username, password, URL, notes, tags, custom fields, folders, local search, a generator with unbiased sampling.
- **Documents** — up to 2 GiB each, streamed and chunk-encrypted, with filenames and all metadata encrypted, viewed in-app with no plaintext ever written to disk.
- **Sync** — encrypted, across trusted devices, integrity-protected against a server that is actively lying.
- **Offline** — full create, read, update, delete, search and document viewing with no network at all.
- **Guarded items** — high-value secrets whose keys are split so that a second device must participate in every decryption. A compromised desktop holding the vault key still cannot open them.
- **Recovery** — a client-generated recovery key the operator never sees, with no operator-assisted path of any kind.

---

## Architecture

```
┌──────────────────────── TRUSTED ────────────────────────┐
│  User device                                             │
│                                                          │
│  ┌──────────── webview (React + TypeScript) ──────────┐  │
│  │  UI only. Holds the fields currently on screen.    │  │
│  └───────────────────────┬────────────────────────────┘  │
│                          │ narrow typed IPC              │
│  ┌───────────────────────┴──── vault core (Rust) ─────┐  │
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

        GUARDED ITEMS add a second required party:
        item key = f(VEK, Z), where Z comes only from a guardian
        device after a user-visible, biometric-confirmed approval.
        A compromised desktop holding the VEK cannot open them.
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

## How it gets built — the ladder

Ten levels, from a simple local password store to a system that survives a malicious server and a compromised endpoint. Each ships something usable, defends against a strictly stronger attacker than the level below, and carries a ceiling on what data may be stored in it.

| Level | Ships | Strongest attacker defended | Data allowed |
|---|---|---|---|
| L0 | Specification ✅ | — | none |
| L1 | Simple local password vault ✅ | File thief | SYNTHETIC |
| L2 | Key discipline — zeroize, page locking, auto-lock ✅ | Memory scraper, unattended screen | SYNTHETIC |
| L3 | Local hardening — unlock backoff, clipboard controls ✅ | Stolen locked device, scripted guessing | THROWAWAY |
| L4 | Documents — per-file keys, chunked STREAM, in-app viewer ✅ | Fingerprinting, plaintext on disk | THROWAWAY |
| L5 | Server and sync — hosted PostgreSQL, passkeys or a passphrase-derived account key, ciphertext sync ✅ | DB theft, passive server, network, account takeover | LOW |
| **L6** | **Integrity — signed Merkle manifest, V1–V10, head attestations, adversary harness ✅** | **Actively malicious server** | LOW |
| L7 | Recovery, rotation, guarded items — *all built and drilled ✅ — guardians, SAS device approval, dual control, presence gate, export; closes on AT-62/63 hardware, clean-machine drill and the independent review* | Data loss; bulk exfiltration from an unlocked endpoint | REAL |
| L8 | Release signing and updates | Malicious update | REAL |
| L9 | Sustained assurance | Everything above, over time | SENSITIVE |

**One thing does not ramp: the cryptographic format is frozen at L1.** Changing the AEAD, the AAD construction or the key hierarchy later is not a code change — it is a migration of every record, file and backup across devices that may be offline for months. So L1 already uses the real primitives. Everything else genuinely starts simple and gets stronger.

The data-class ceiling is enforced in the binary with a banner that cannot be disabled. Real credentials wait for L7 **and** for the independent cryptographic review to close.

Full detail: `src/docs/ROADMAP_AND_PHASES.md`.

---

## Platform order

**Web application first. Desktop application after the web app is complete.**

Both run the same Rust core. The web build compiles it to WebAssembly inside a dedicated Web Worker; the desktop build will link it natively under Tauri. Same crate, same cryptographic format — a vault made in the browser opens on the desktop unchanged.

The web build has one limit no code can remove: **the server delivers the app on every page load**, so whoever controls the host can serve a version that captures the passphrase. The desktop build, installed once and updated through a signed channel, does not have this problem. So the web build's data-class ceiling runs one step below the desktop's from L7 onward, and client documents belong on the desktop. Full treatment: master spec, Part VIII §9.

---

## Stack

| Layer | Choice | Why |
|---|---|---|
| Cryptographic core | Rust | Keys must live outside a garbage-collected heap. Non-negotiable |
| Web runtime (now) | Rust → WASM in a Web Worker | The worker has its own heap; the page gets rendered fields over a typed message protocol, never keys |
| Desktop shell (later) | Tauri | The primary process is Rust; the webview is a client of it. Electron's main process is Node, which puts keys in a JS heap by construction |
| UI | React + TypeScript + Vite | Presentation only |
| Backend | Node.js + TypeScript, Fastify | The server does no cryptography, so the language choice carries little security weight |
| Validation | Zod | Schema validation at every trust boundary |
| Database | PostgreSQL | Constraints, RLS, maturity |
| Object storage | S3-compatible | Ciphertext only |
| Authentication | WebAuthn / passkeys | Phishing-resistant, and separate from vault unlock |

Technology may be substituted, **but not in a direction that weakens the cryptographic or trust-boundary requirements.** Moving the client off Rust is a design change, not an implementation detail.

---

## Repository layout

```
sns_vault/
├── README.md                             # this file — project overview
├── SNS_VAULT_MASTER_SPECIFICATION.md     # complete technical + security spec, 16 parts
│
├── .claude/
│   ├── agents/vault-breaker.md           # adversarial reviewer, run before closing a ladder level
│   └── commands/red-team.md              # /red-team <L1..L9>
│
└── src/
    ├── docs/
    │   └── ROADMAP_AND_PHASES.md         # ladder, phases, gates, findings log, dependency reviews
    │
    ├── core/                             # ── THE SECURITY BOUNDARY ── (Rust, created at L1)
    │   │                                 # #![forbid(unsafe_code)] — all key material lives here
    │   │                                 # kdf · aead + AAD builder · stream · keys · cbor
    │   │                                 # merkle · records · guarded · documents · index
    │   │                                 # lock · backoff · reaper
    │   ├── keychain/                     # OS secure storage
    │   ├── device_identity/              # Ed25519 device key in platform storage
    │   ├── clipboard/                    # per-OS exclusion flags, timed clear
    │   ├── lifecycle/                    # sleep / session-lock / suspend detection, FDE check
    │   └── sandbox_worker/               # thumbnails + text extraction, sandboxed
    │
    ├── app/                              # React + TypeScript — presentation only, NO KEYS
    │                                     # vault · documents · auth · sync · search · generator
    │
    ├── server/                           # Node.js + TypeScript (Fastify) — NO CRYPTOGRAPHY
    │                                     # auth · devices · vault · sync · objects · relay
    │                                     # audit · middleware · migrations
    │
    └── tests/
        ├── crypto/                       # known-answer vectors, nonce uniqueness, AAD symmetry
        ├── integration/                  # end-to-end flows, offline/online, conflicts
        ├── security/                     # AT-01 … AT-64 from Part XIV
        │   └── adversarial_server/       # substitution, rollback, withholding, fork harness
        └── fuzz/                         # cargo-fuzz: CBOR, STREAM, backup container, manifest
```

Directories under `src/` are created as their ladder level is reached. Nothing is scaffolded ahead of the level that needs it.

### Boundary rules the layout encodes

1. **`src/core/` is the only place key material exists.** Every file in it is reviewed by two people.
2. **`src/app/` contains no cryptography.** It holds typed IPC bindings and UI. Anyone adding a cipher there is doing something wrong.
3. **`src/server/` contains no cryptography** beyond TLS termination and signature verification as a convenience filter. It has no key with which to encrypt or decrypt vault data.
4. **`src/tests/security/adversarial_server/`** runs in CI, not as a one-off. It is what keeps the anti-malicious-server guarantees honest as the code changes.
5. **The master specification is normative.** Code follows it. When code needs to differ, the spec changes first — with a version bump and a migration plan.

---

## Testing and red-teaming

Two independent things, both required:

- **64 security acceptance tests** (Part XIV) verify that the controls we designed actually work. Gated per commit, per release, quarterly and annually.
- **A standing red team** (Part XVI) looks for the controls we forgot to design: a purpose-built adversarial-server harness with 16 attack modes, fuzzing, Wycheproof vectors, differential testing, the in-repo `vault-breaker` agent, and off-the-shelf offensive tooling for the API and infrastructure from L5 onward.

```bash
/red-team L3
```

> **A ladder level closes when its acceptance tests pass AND its red-team pass produces no open Critical or High finding.**

Passing tests alone has never been evidence of security.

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

- Malware on an unlocked endpoint defeats standard-tier items. Guarded items reduce this to one visible approval per secret; they do not make an infected machine safe.
- Losing both the master passphrase and the recovery key means the data is gone. There is no operator path.
- Losing every guardian makes guarded items unreadable unless the recovery key is used to downgrade them.
- A revoked device keeps whatever it already read. Rotation stops future reads; it does not recall past ones.
- The operator can see activity metadata — object counts, padded sizes, sync timing — even though it cannot see content.
- A single-device vault cannot detect a fork. Enrol a second device.
- Documents are not scanned for malware, because the server has no plaintext to scan.
- External-open writes a decrypted copy to disk for as long as the file is open.
- Full-disk encryption is a deployment requirement, not an optional extra.
- Storing a TOTP seed beside its password collapses two factors into one. The product says so, and defaults such records to guarded tier.
- No multi-user sharing, no ethical walls, no supervisory access. A single-user vault has no wall.

---

## Status and next step

**L2 built — web application.** A local password vault in the browser with key discipline and auto-lock: create, unlock, add, edit, delete, search, generate, reveal, copy, plus idle and background-tab locking.

Neither level is formally *closed*. L1 still needs Wycheproof vectors, fuzz targets and `/red-team L1`; L2's AT-24 memory-residency scan needs the desktop build, and `/red-team L2` has not run. **Synthetic data only.**

### Run it

Prerequisites: Rust stable with the `wasm32-unknown-unknown` target, `wasm-bindgen-cli 0.2.100`, Node 22+.

```bash
cd src/core && cargo test
```

```bash
cd src/app && npm install --ignore-scripts && npm run build:core && npm run dev
```

The server (optional — the vault works fully offline without it):

```bash
cd src/server && npm install --ignore-scripts && npm run db:init && npm run migrate && npm run dev
```

Then open http://localhost:5173. Checks: `npm run check` (typecheck + hygiene gate).

**Next: close L1 and L2**, then **L3** — encrypted local store hardening, unlock backoff, clipboard controls with the Windows history/cloud-clipboard exclusion flags.
