# SNS Vault — Roadmap, Phases and Gates

**Version 2.0 · September 2026**

The build plan. What to build, in what order, how strong each step is, what it still cannot stop, and what data you are allowed to put in it.

The technical and security detail this plan implements lives in `SNS_VAULT_MASTER_SPECIFICATION.md` at the project root, referenced below by Part number. The project overview is `README.md`.

---

## Contents

- [1. Build Ladder — L0 to L9](#1-build-ladder-l0-to-l9)
- [2. Phase Roadmap by Component](#2-phase-roadmap-by-component)
- [3. Production Readiness Gate](#3-production-readiness-gate)
- [4. Findings Log](#4-findings-log)
- [5. Dependency Reviews](#5-dependency-reviews)

---



<div style="page-break-after: always"></div>

# 1. Build Ladder — L0 to L9

---

Build the vault in ten levels, from a simple working password store to a system that survives a malicious server and a compromised endpoint. Each level ships something usable, defends against a strictly stronger attacker than the one below it, and has an entry gate, an exit gate, and an explicit statement of **what an attacker can still do**.

---

### The one thing that does not ramp

> **The on-disk and on-wire cryptographic format is frozen at L1 and never weakened.**

Everything else on this ladder genuinely starts simple and gets stronger. The format cannot, for a practical reason: changing the AEAD, the AAD construction, the key hierarchy or the record envelope later is not a code change, it is a migration of every record and every file in every vault and every backup, coordinated across devices that may be offline for months.

So L1 already uses XChaCha20-Poly1305 with full AAD binding, Argon2id at the pinned profile, and the real key hierarchy from Part II. That is not over-engineering the first version — it is the one decision that is expensive to defer and cheap to get right on day one.

What ramps instead:

| Ramps | Does not ramp |
|---|---|
| Hardening (memory, locking, clipboard, temp files) | AEAD algorithm and AAD construction |
| Attack surface defended (local → network → malicious server → compromised endpoint) | Key hierarchy shape |
| Feature surface (passwords → documents → sync → guarded items) | Argon2id being the KDF |
| Operational maturity (tests, review, signing, bounty) | Record and file envelope structure |
| **What data you are allowed to put in it** | The rule that the server never holds a key |

---

### Data authorization — the safety rail

The ladder means early levels are genuinely insecure. So each level carries a **data class** that you are permitted to store in it. This is the mechanism that makes "start simple" safe rather than reckless.

| Class | Meaning |
|---|---|
| **SYNTHETIC** | Generated fixtures only. Nothing that exists anywhere else. |
| **THROWAWAY** | Accounts created for testing, with no value, on services you do not care about. |
| **LOW** | Your own real but low-consequence credentials. Forum logins. Nothing financial, nothing recovery-capable, no client data. |
| **REAL** | Real credentials. Still no client documents. |
| **SENSITIVE** | Client documents, privileged material, financial credentials. |

The client **enforces this**: a build compiled below L7 carries a `data_class` ceiling, displays a persistent banner naming it, and refuses to disable the banner. Shipping a pre-L7 build without the banner is a release-blocking defect.

---

### The ladder

#### L0 — Specification

**Build:** nothing. **Status: complete.**

The frozen spec set (Parts I–XVIII). Threat model, cryptographic spec, acceptance tests written *before* the code they test.

**Exit gate:** spec frozen; Part II reviewed internally; an independent cryptographic review booked (not yet performed).
**Data class:** none.

---

#### L1 — Simple password vault, correct crypto

**The "simple pass vault" you asked for.** One browser, one device, no server, no network code at all.

**Platform: web application** (decided 2026-09-22). The Rust core compiles to WebAssembly and runs in a dedicated Web Worker; the vault lives in that browser's IndexedDB. The desktop application follows the web application and reuses the same core crate unchanged — see master spec Part VIII §9.

**Build:**
- `src/core` in Rust: Argon2id → MK → KEK, random VEK, wrapped VEK
- XChaCha20-Poly1305 with the full AAD builder (all 11 context tags defined, `0x01`/`0x02` live)
- Canonical CBOR record envelope, Padmé padding
- Record CRUD: title, username, password, URL, notes, tags
- Password generator with rejection sampling
- Plain local search
- Minimal UI: unlock, list, view, edit, copy

**Defends against:** someone who steals the vault file. That is the entire claim.

**An attacker can still:** read every key out of memory, find plaintext in swap, read the clipboard forever, walk up to an unattended unlocked app, and recover plaintext from a crash dump. There is no lock, no zeroization, no clipboard clearing.

**Exit gate:** AT-07, AT-34, AT-35, AT-36, AT-37 pass. The vault file survives a canary sweep.
**Data class:** **SYNTHETIC**

**Status (2026-09-22): BUILT — exit gate tests passing, red-team pass not yet run, so L1 is not closed.**

| Gate item | Result |
|---|---|
| AT-07 bit-flip over ciphertext, tag, nonce and AAD | Pass |
| AT-34 known-answer vectors — XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha §A.3.1), Argon2id (RFC 9106), HKDF-SHA-256 (RFC 5869) | Pass |
| AT-35 nonce uniqueness, 10⁶ per commit and 10⁷ full run | Pass (10⁷ in 15.5 s) |
| AT-36 canonical CBOR, golden encoding, non-canonical rejection | Pass |
| AT-37 key wrapping — wrong passphrase, tampered header fields, wrong generation, below-floor params | Pass |
| AT-08 / AT-09 substitution and rollback, including forged envelope metadata | Pass (early — formally an L5 gate) |
| Canary sweep, native (raw, hex, base64 ×3, UTF-16) | Pass |
| Canary sweep, in-browser over raw IndexedDB bytes | Pass |
| Tamper on disk → item refused and surfaced, not silently dropped | Pass (browser) |
| `cargo clippy -D warnings`, native and wasm32 | Clean |
| Wycheproof vectors — 306 XChaCha20-Poly1305 + 86 HKDF-SHA-256, vendored under `src/core/tests/vectors/` | Pass (2026-09-23) |
| Randomized robustness — 20 000 envelope mutants, 20 000 arbitrary-byte decoder inputs, 48 header mutants, 3 000 record round-trips | Pass (2026-09-23) |
| **Outstanding before L1 closes** | Coverage-guided fuzzing (`cargo-fuzz`, needs a Linux CI job — see below); `/red-team L1` |

**On fuzzing.** `cargo-fuzz` requires a nightly toolchain and libFuzzer, which is not workable on the `x86_64-pc-windows-msvc` development host. `src/core/tests/robustness.rs` provides deterministic, seeded, structure-aware randomized testing instead: it runs on every commit on any platform and covers the same bug shapes (panics, unbounded allocation, acceptance of malformed input), but explores far less of the state space. Real fuzz targets remain an open L1 item for a Linux CI job, and a green robustness run must not be read as equivalent.

Measured: Argon2id at 256 MiB / t=3 / p=4 takes **~1.3–1.5 s to unlock** in the browser (WASM, single-threaded), ~5 s on the very first run including WASM compilation and memory growth.

Delivered ahead of its ladder level, because it cost nothing extra: key zeroization on lock (L2), passphrase bytes transferred and zeroized rather than copied (L2), the worker boundary keeping keys out of the page heap (L2), and a strict production CSP (L5).

---

#### L2 — Key discipline

Nothing new for the user. Everything new for an attacker.

**Build:**
- Every key type `Zeroize + ZeroizeOnDrop`, no `Clone`, no `Debug`
- Locked-page allocator, `mlock`/`VirtualLock`, `MADV_DONTDUMP`
- Core dumps disabled; panic hook zeroizes before abort
- Lock state machine with idle timeout and manual lock
- Narrow typed IPC — **no key material crosses into JavaScript**
- `#![forbid(unsafe_code)]` in **src/core**
- Prohibited-content log gate in CI

**Defends against:** memory scraping, crash-dump forensics, an unattended unlocked screen.

**An attacker can still:** read the local database if they get the file *and* the passphrase; harvest the clipboard; recover pages from hibernation.

**Exit gate:** AT-20, AT-24, AT-25, AT-40 pass.
**Data class:** **SYNTHETIC**

**Status (2026-09-23): BUILT for the web target — exit gate met except AT-24, which needs the desktop build. Red-team pass not yet run, so L2 is not closed.**

| Gate item | Result |
|---|---|
| AT-20 lock triggers — manual, idle, background tab, page unload | Pass. Idle lock fired at the configured deadline; background lock fired 3.0 s after a 3 s policy |
| AT-25 IPC sweep — every message crossing the page/worker boundary recorded and searched | Pass. No key material, no envelopes, no byte arrays ≥32, no whole-vault payload. Only the fields the user typed or explicitly revealed |
| AT-40 log sweep + static hygiene gate | Pass. Gate proven by a planted violation, which it caught |
| Locked worker refuses every data verb | Pass — `search`, `view`, `reveal`, `save`, `remove` all return "vault is locked" |
| Master passphrase never appears in page↔worker traffic | Pass — the buffer is transferred and zeroized, never copied |
| `SecretKey`: no `Clone`, no `Copy`, no derived `Debug`, no serde | Enforced by the hygiene gate, not by a self-scanning test |
| Page locking (`VirtualLock`) on native | Pass |
| **AT-24 crash-dump / swap / hibernation scan** | **Not met — deferred to the desktop build.** See below |

**Why AT-24 is deferred, stated plainly.** The test requires forcing a crash and scanning the dump, the pagefile and the hibernation image for key material. A browser tab has no core dump to suppress, no `RLIMIT_CORE` to set, and no way for a page to inspect the worker's memory — and that last point is a security property, not an obstacle to work around. Zeroization is verified by unit test (`secret::tests::wipe_clears_the_bytes`) and by the locked worker refusing all access; *residency* verification arrives with the desktop target, where the platform actually exposes it.

**Also deferred to the desktop build:** `RLIMIT_CORE = 0`, the zeroizing panic hook, and `WerRegisterExcludedMemoryBlock`. The `mem_lock` module implements the real `mlock`/`VirtualLock`/`MADV_DONTDUMP` calls now and reports `Unsupported` in the browser, so the desktop build inherits working code rather than a stub.

**Browser-specific note.** `keyPagesLocked` is reported to the UI as `false` in the browser and is not hidden: WebAssembly has one host-managed linear memory with no page-locking primitive (master spec, Part VIII §9).

---

#### L3 — Local hardening

**Build:**
- Local store encrypted with the same envelopes as the eventual server — never a decrypted convenience copy
- Unlock backoff, surviving restart and clock manipulation
- Clipboard: timed clear, clear on lock, never clobber a later copy
- All lock triggers: OS session lock, sleep, screensaver, suspend, exit, crash
- FDE detection and the honest warning
- Untrusted-input limits on the CBOR parser; first robustness targets

**Defends against:** a stolen locked device, clipboard harvesting, a scripted local passphrase attacker.

**An attacker can still:** everything at the endpoint once the vault is unlocked. And there is still no sync, so there is no server to attack.

**Exit gate:** AT-23, AT-41, AT-42, AT-43 pass.
**Data class:** **THROWAWAY**

**Status (2026-09-23): BUILT for the web target. Red-team pass not yet run, so L3 is not closed.**

| Gate item | Result |
|---|---|
| AT-41 unlock backoff — escalating penalty (0, 0, 5 s, 15 s, 60 s, 5 min, 30 min) | Pass. Throttled attempts return in **0.00 s**, before any key derivation, so a locked-out attacker gets no Argon2id oracle |
| AT-41 backoff survives restart | Pass. Penalty intact across two fresh workers; the correct passphrase is refused while it runs |
| AT-41 backoff resists clock manipulation | Pass **by construction** — `backoff.ts` contains zero references to `Date.now()`; elapsed time is credited only from `performance.now()`, so neither a forward nor a backward clock change affects it |
| AT-41 success resets the counter | Pass — failures 3 → 0, penalty → 0 |
| AT-23 clipboard timed clear | Pass |
| AT-23 clipboard cleared on lock, immediately | Pass (0 ms) |
| AT-23 never clobbers a value the user copied afterwards | Pass — outcome `superseded`, the user's value left intact |
| AT-23 clipboard-read permission denied | Pass — refuses to blank and reports it, rather than destroying unknown clipboard contents |
| AT-42 locked vault exposes nothing | Pass (verified at L2; every data verb returns "vault is locked") |
| AT-43 parser robustness | Pass — see the L1 note on fuzzing; coverage-guided fuzzing still outstanding |
| Local store holds ciphertext only | Pass (verified at L1 by the in-browser canary sweep) |
| **Not met on the web target** | Windows clipboard-history / Cloud Clipboard exclusion; full-disk-encryption detection |

**What the web target cannot do here, stated rather than glossed.**

1. **Windows Clipboard History and Cloud Clipboard.** Suppressing these needs the `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory` and `CanUploadToCloudClipboard` clipboard formats, which a browser cannot set. So "clears in 20 seconds" means the clipboard is cleared — not that Win+V history and the user's Microsoft account have forgotten it. The settings panel says this and suggests Show over Copy for users with clipboard history enabled. The desktop build sets the flags.
2. **Full-disk-encryption detection.** A page cannot query BitLocker, FileVault or LUKS. The desktop build checks and warns; the web build cannot, and does not pretend to.
3. **Backoff storage is not OS-protected.** It lives in IndexedDB, which a local attacker with devtools can edit. The Argon2id cost is the control that actually holds; the backoff is defence in depth against scripted guessing. The desktop build moves this state into OS secure storage.
4. **A penalty does not decay while the app is closed.** Elapsed time is credited only while the worker is running and observing. Closing the tab and returning restarts the full wait — the conservative direction, chosen because the alternative is trusting a clock the attacker controls. The unlock screen states this.

---

#### L4 — Documents

**Build:**
- Per-file FCK wrapped under FileKEK
- STREAM chunked encryption, 1 MiB chunks, final-flag and counter in nonce *and* AAD
- Padmé padding of plaintext before chunking
- All file metadata inside the encrypted header
- In-app viewing with no plaintext written to disk
- External-open: explicit consent and a plain warning
- Document text folded into the local index

**Defends against:** filename and size fingerprinting, plaintext left on disk, malicious documents.

**An attacker can still:** everything at the endpoint once the vault is unlocked. Still no network.

**Exit gate:** AT-12, AT-13, AT-15, AT-16, AT-17, AT-44 pass.
**Data class:** **THROWAWAY**

**Status (2026-09-23): BUILT for the web target. Red-team pass not yet run, so L4 is not closed.**

| Gate item | Result |
|---|---|
| AT-12 truncation — dropping the final chunk, and relabelling an earlier chunk as final | Pass. The final flag is in both the nonce and the AAD |
| AT-13 reordering — every chunk tried in every position | Pass. Each chunk authenticates only in its own slot |
| AT-15 filenames and metadata never in the clear | Pass — swept the real IndexedDB after importing three documents: filename, body text, MIME type and even the PNG magic bytes all absent |
| AT-16 size padding | Pass — plaintext is padded to a Padmé bucket before chunking; stored size = padded length + one tag per chunk |
| AT-17 no plaintext on disk from in-app viewing | Pass — bytes are decrypted in the worker and rendered from an in-memory blob URL, revoked on close (verified: the URL 404s afterwards) |
| Per-file content keys, wrapped under FileKEK with `AAD(0x09)` | Pass |
| Cross-file and cross-vault chunk substitution | Pass — a chunk from another document is refused |
| Tampered chunk on disk | Pass — "integrity check failed", the document refuses to open |
| Multi-chunk streaming in the real browser | Pass — a 2.3 MB import produced 3 chunks and round-tripped byte-exact |
| Import never routes plaintext through the page | Pass — the `File` object is transferred to the worker, which slices, pads, seals and stores it |
| **Not met** | AT-44 malicious-document corpus; sandboxed thumbnail/extraction worker; document text in the search index; version history |

**What the web target cannot do here.**

1. **No `snsvault://` protocol handler.** The desktop build streams decrypted bytes to its viewer through a Rust-side protocol handler, so they never become a page-reachable object. The browser has no equivalent; the closest available is an in-memory blob URL, revoked the moment the viewer closes. The bytes are in the page while a document is open — the same exposure as a revealed password.
2. **Download is the external-open path, and it cannot be reaped.** The desktop build writes to a tracked temp directory and deletes the file on lock. A browser download goes to the user's Downloads folder and stays there; the app cannot delete it, and locking will not. The download button therefore carries an explicit warning stating exactly that, and requires a second confirmation.
3. **PDF rendering uses the browser's own viewer** in a `sandbox=""` iframe (no scripts, no network, no downloads from inside the document). The spec's bundled PDF.js with scripting disabled arrives with the desktop build.
4. **No sandboxed extraction worker yet.** Thumbnails and full-text extraction — the largest memory-safety surface in the product — are not implemented, so AT-44 has nothing to test yet. Until they are, document search matches filenames only.
5. **64 MiB in-app view limit.** Above it the bytes are never brought into the page; download is the only route.

---

#### L5 — Server and sync, trusting the server

**The first network level, and deliberately the weakest one.**

**Build:**
- Fastify API, PostgreSQL, least-privilege role, Zod validation
- WebAuthn/passkey registration and assertion, opaque server-side sessions
- Device registration (no approval ceremony yet)
- Ciphertext sync: pull, push, revisions, `operation_id` replay protection
- Chunked resumable uploads
- Offline queue and reconnect
- Infrastructure hardening, rate limits

**Defends against:** database theft, passive server compromise, network interception, account takeover.

**An attacker can still — and this is the point of naming this level separately:** if they control the server, they can **silently drop records and show two of your devices two different histories.** AAD binding blocks substitution and rollback from L1, but nothing yet detects withholding or a fork. **A malicious server is not yet defended against.**

**Exit gate:** AT-01 to AT-04, AT-08, AT-09, AT-18, AT-19, AT-28, AT-46, AT-47, AT-48, AT-53, AT-54 pass.
**Data class:** **LOW**

**Status (2026-09-25): COMPLETE AND VERIFIED END TO END. The shipped build is L5 / LOW.**

A vault was created in a real browser, a record was saved, an account was created, and the record
was pushed to a hosted PostgreSQL (Neon) and pulled back — observed, not inferred. The database
afterwards held one `vault_records` row: 330 bytes of `bytea`, with a sweep for the plaintext of
the record finding nothing.

**How sign-in was unblocked.** L5 originally waited on a platform authenticator that this machine
does not have. Rather than wait, a second credential was built — an **account identity key**
(Part III §1b, `core/src/identity.rs`): Argon2id over the master passphrase and a server-issued
salt, HKDF to an Ed25519 seed, and a signature over a challenge that binds the ceremony and the
account name. Nothing is stored on the device, so it also answers the case that forced this work in
the first place — a browser that refuses to store anything can still reach its vault.

It is deliberately the *weaker* of the two credentials and is labelled as such on screen: anyone
holding a stolen database can guess passphrases against the stored public key offline. A passkey
cannot be guessed at all. Both are offered; the trade-off is stated where the choice is made.

Real PostgreSQL 17.6 runs from extracted binaries under `%LOCALAPPDATA%\sns-vault-pg` — a loopback-only cluster on port 55432, no Windows service, no administrator rights. Genuine roles and privileges, so nothing in the exit gate had to be deferred for want of a database.

| Gate item | Result |
|---|---|
| AT-19 passkey registration and assertion | Pass — 8 tests against a software authenticator built in `test/authenticator.js`, exercising the server's real verification |
| AT-19 tampered signature, replayed challenge, cross-ceremony challenge | All refused |
| AT-19 sign-counter regression (cloned authenticator) | Refused and audited |
| AT-19 session cookie shape | `__Host-` prefix, `HttpOnly`, `SameSite=Lax` |
| AT-19 logout revokes immediately | Pass — opaque server-side sessions, no JWT to outlive revocation |
| AT-46 IDOR sweep | Pass — cross-account vault, records, chunks and devices all unreachable; a forbidden id and a nonexistent id return an identical 404 |
| AT-47 replayed `operation_id` | Refused (409) |
| AT-47 stale revision | Refused (409) |
| AT-47 cursor monotonicity | Enforced by a **database trigger** — a direct `UPDATE` winding it back is rejected by PostgreSQL, not by application code |
| AT-47 chunk upload idempotency | Identical re-upload is a no-op; a different chunk at the same coordinates is refused |
| AT-01 no plaintext in the database | Pass — canary sweep over every text column in every table |
| AT-01 schema audit | Pass — no column named for a password, secret, key or plaintext exists |
| AT-54 least-privilege role | Pass — the application role cannot run DDL, cannot modify or delete audit events, and is not a superuser |
| AT-28 foreign origin | Refused with 403; no `Access-Control-Allow-Origin` is ever sent to one |
| AT-28 malformed input | Uniform 400, no stack trace, no SQL, no internal detail |
| AT-28 injection attempt in a path parameter | Treated as data; parameterised queries throughout |
| AT-28 security headers | CSP `default-src 'none'`, `nosniff`, `no-referrer`, `frame-ancestors 'none'` |
| AT-49 rate limiting | Pass — per account, and the state lives in the database so it survives a restart |
| **Not yet verified** | The browser passkey ceremony and the end-to-end sync round trip |

**Two real bugs the test suite caught**, both of which would have reached production:

1. **Account deletion was impossible.** Audit events were made append-only with PostgreSQL rewrite `RULE`s (`DO INSTEAD NOTHING`), which silently swallow the `DELETE` issued by a foreign-key cascade. PostgreSQL then aborts the parent delete with *"referential integrity query gave unexpected result"*. Fixed in `002_audit_append_only.sql`: append-only is a privilege question, so it is enforced with privileges — the application role gets `INSERT` and `SELECT` and nothing more.
2. **The registration rate limit blocked the test suite**, which is the limiter working correctly. The limit stays; the suite raises it explicitly through an environment variable rather than the control being weakened for everyone.

**What closed the remaining gate items.**

| Gate item | Result |
|---|---|
| End-to-end sync round trip | Pass — observed in the browser: create vault, save record, create account, sync. Cursor advanced 0 → 1, one sent, one received |
| Ciphertext only in the hosted database | Pass — `vault_records.envelope` is `bytea`; a sweep for the record's plaintext across every text column found nothing |
| Account reachable with no device storage | Pass — account identity keys derive from the passphrase alone; `test/accountkey.test.js` round-trips a vault through a client that stored nothing |
| Signature bound to one ceremony and one account | Pass — purpose byte and account name are inside the signed message; a registration signature presented as a sign-in is refused, as is one made for another account |
| An unknown account name is indistinguishable from a wrong passphrase | Pass — same status, same message, and the salt handed to an unknown name is a stable per-name decoy derived from a server-held key |
| Replayed challenge | Refused |
| Two spellings of one account name | Folded to one account before storage or lookup |

**Two defects this found that a green test suite had not** — both recorded as F-0001 and F-0002
above. One made browser sessions impossible; the other made every real push fail validation. Both
were invisible to a suite that drives the server through `inject` and generates its own ids. The
lesson is written into the rules below.

**What is still unexercised.** `passkey.ts` — the browser half of the WebAuthn ceremony. The server
half is thoroughly tested, and sign-in no longer depends on it, but that file's code has never run.
Logged as F-0003 rather than quietly counted as done.

---

#### L6 — Integrity: surviving a malicious server

The largest single jump on the ladder.

**Build:**
- Signed Merkle manifest: every live object a leaf, tombstones as positive assertions
- Client verification V1–V11, no check disableable by configuration
- `last_seen_counter` and envelope hash in OS secure storage
- `manifest_counter` monotonicity as a **database constraint**
- Device roster inside the signed manifest
- SAS device-approval ceremony (6-digit, both screens)
- Cross-device head attestations and fork detection (F1–F3)
- Conflict UI with field-level diffs, no silent merge
- **Adversarial-server harness in CI**

**Defends against:** an actively malicious server. Withholding, forking, rogue device injection, roster forgery.

**An attacker can still:** compromise the endpoint and read the unlocked vault in bulk. Deny service.

**Exit gate:** AT-10, AT-11, AT-14, AT-21, AT-50 pass, and the adversarial harness runs green in CI on every commit.
**Data class:** **LOW**

**Status (2026-09-28): BUILT AND EXERCISED AGAINST A SERVER THAT ACTUALLY LIES. Shipped level L6 / LOW.**

The adversary was built first, as planned: `src/server/adversary.mjs` is a proxy that sits in front of
the real API and mounts each attack a server can mount without being able to decrypt anything. The
defences were then wired in and run against it in a real browser, not in a harness that shares the
client's assumptions.

| Attack the proxy mounted | What the client did | Check |
|---|---|---|
| Flipped one bit of the manifest | Refused, named the check, halted sync | **V1** |
| Served an older, perfectly-signed manifest | Refused — the counter had already advanced | **V3** |
| Claimed the vault had no manifest at all | Refused — losing a manifest we have verified is a rollback | **V3** |
| Rewrote the device's own head attestation | Refused before the fork comparison ran | **F0** |
| Dropped one record from a fresh device's first pull | Refused, nothing written locally, vault stayed empty rather than silently short one item | **V9** |

The last row is the one the level exists for. A new browser restoring a vault from a server that
quietly omits an item used to end with a vault that looked complete and was not. It now ends with the
sync halted and the reason on screen.

**What makes withholding detectable:** deletion is a *signed assertion*, not an absence. Tombstones
are Merkle leaves. There is no way for the server to remove an object from the set without producing
a manifest it cannot sign.

**Built**

| Piece | Where |
|---|---|
| Merkle manifest, leaves, canonical CBOR, Ed25519 over a VEK-derived key | `core/src/manifest.rs` |
| V1–V10 with the failed check named in the error | `core/src/manifest.rs` |
| F0–F3 head attestations and fork comparison | `core/src/manifest.rs` |
| `manifest_counter` monotonic as a **database trigger** | `server/db/004_manifest.sql` |
| Manifest and attestation storage, `LIMIT`ed | `server/src/routes.js` |
| Head, device identity and the verified leaf set, in a database sync never touches | `app/src/vault/integrity.ts` |
| Pull → verify → push → publish → attest, in that order | `app/src/vault/sync.ts` |
| Fail-closed latch and the unmissable alert | `app/src/vault/vault.worker.ts`, `app/src/components/IntegrityAlert.tsx` |
| The lying server | `server/adversary.mjs` |

**The order matters and is the least obvious part.** Verification happens *before* the push, because
the manifest describes the server's state: anything of ours not yet pushed must not be in the
comparison, or every sync with a pending edit would look like an attack.

**Three concessions, each stated where it is made rather than only here**

1. **Per-device signing keys are derived from the VEK**, not generated per device. Against a
   malicious server — the adversary this level is about — that is sufficient, because the server has
   no VEK. It means the roster records which devices enrolled, not which device acted. Hardware-backed
   device keys are L7.
2. **A device meeting the vault for the first time enrols itself.** Refusing would mean a vault could
   never be recovered onto a new machine, which is the case the server copy exists for. Anyone able to
   do this already holds the passphrase. The SAS ceremony that makes the roster a *control* rather
   than a record needs a second device and is outstanding.
3. **The head lives in a separate IndexedDB database, not OS secure storage**, which browsers do not
   have. It is out of the server's reach, which is the adversary in scope; it is not out of reach of
   anything else on the machine, and clearing site data wipes it. When it is gone the next manifest is
   first contact again, and the app says so on screen instead of implying a check it cannot make.

**Still outstanding at this level:** the SAS device-approval ceremony, field-level conflict UI (today
a pulled object can land on an object edited locally, and the local edit stays pending rather than
being merged), and running the adversary in CI on every commit rather than on demand.

**Plan (2026-09-25, next up).** Ordered so that each step is testable before the next one depends on
it, and so that the hardest thing — a server that lies — is built as a test double *first*, not last.

| # | Step | Where | What proves it |
|---|---|---|---|
| 1 | **The lying server.** A proxy in front of the real API that can drop objects from a pull, replay an old manifest, reorder a delta, or serve device A's view to device B. Built before any defence, so no defence can be written to pass a harness that shares its assumptions. | `src/server/test/adversary/` | Its own tests: each attack visibly succeeds against today's L5 client |
| 2 | **Merkle manifest in the core.** BLAKE3 over a canonical CBOR leaf per live object; a tombstone is a leaf too, so deletion is an assertion rather than an absence. Signed with the same Ed25519 the account key already uses. | `core/src/manifest.rs` | Known-answer vectors; a leaf reordering changes the root |
| 3 | **Client verification V1–V11.** Every pull checks the manifest before anything reaches storage. No check is configurable — a disableable integrity check is not one. | `core/src/manifest.rs`, `app/src/vault/sync.ts` | Each of the step-1 attacks now fails, with the specific check named in the error |
| 4 | **Monotonic `manifest_counter` as a database constraint.** Like the sync cursor already is: a trigger, not application code, so a compromised API process cannot wind it back. | `db/004_manifest.sql` | A direct `UPDATE` winding it back is rejected by PostgreSQL |
| 5 | **Last-seen head, kept outside the server's reach.** The client remembers the last root and counter it accepted; an older one is a rollback, a different one at the same counter is a fork. | `app/src/vault/storage.ts` | Replaying an old manifest is refused even though it is correctly signed |
| 6 | **Device roster inside the manifest, and SAS approval.** A new device is admitted by a 6-digit code shown on both screens, not by the server saying so. | core + UI | A device injected by the server alone is rejected |
| 7 | **Conflict UI.** Field-level diffs, no silent merge, no last-write-wins. | `app/src/screens/` | Two devices editing one record produce a choice, not a loss |
| 8 | **Adversarial harness in CI**, running every step-1 attack on every commit. | CI | Green, and red when a check is removed |

**One thing to decide before step 2:** the manifest signing key. The account identity key is derived
from the passphrase, which means it exists only while the user is signing in — the manifest must be
signable whenever the vault is unlocked. It should therefore be its own key, derived from the VEK
through the existing `labels::MANIFEST` branch, which is already reserved for exactly this.

---

#### L7 — Recovery, rotation, guarded items

**Build:**
- Recovery key: 24 words, verified at onboarding, never transmitted
- Recovery flow with forced VEK rotation and roster reset
- `sns-backup/1` containers, generations, restore with rollback awareness
- VEK rotation, master-password change, format migration machinery
- Post-rotation backup handling
- **Guarded items:** per-item key split, guardian wrap/reveal/ratchet, sealed relay
- Guardian enrolment (FIDO2 `prf`, second desktop), dual control
- Anti-fatigue: number matching, burst lockout, per-item prompts
- Tier A presence gates

**Defends against:** permanent data loss; and — for guarded items — **bulk exfiltration from a compromised unlocked endpoint.**

**An attacker can still:** read any item you personally open while they are resident. Guarded items reduce bulk theft to one visible human approval per secret; they do not make an infected machine safe.

**Exit gate:** AT-22, AT-31, AT-32, AT-33, AT-51, AT-52, AT-55 to AT-64 pass. Restore drill and guardian-loss drill both complete on clean machines.
**Data class:** **REAL** — *only after the independent cryptographic review in Section 3 closes.*

**Status (2026-09-29): FEATURE-COMPLETE AND DRILLED. The shipped level stays at L6 / LOW.**

All three subsystems — recovery and rotation, backups, guarded items — are built and have been run
end to end in real browsers. The level still does not close: AT-62 (platform biometrics) and AT-63
(FIDO2 `prf` guardian) cannot be exercised in this environment, the guardian-loss drill has been run
in browsers on one machine rather than on clean machines, and rule 7 — the independent cryptographic
review — has not started. The banner does not move until the gate does.

#### Done — recovery and rotation

| Piece | Where |
|---|---|
| 24-word recovery key, BIP-39, checksum verified locally | `core/src/recovery.rs` |
| `RecoveryKEK = HKDF(RK, salt_recovery, "sns_vault/v1/recovery" ‖ generation)`, AAD `0x07` | `core/src/recovery.rs` |
| Header format extended, old headers still open and are not rewritten | `core/src/header.rs` |
| Recovery flow: unwrap → new passphrase → **forced rotation** → new key | `core/src/session.rs` |
| VEK rotation, every record re-encrypted, revisions preserved | `core/src/session.rs` |
| Document rewrapping — body untouched, only the content key moves | `core/src/file.rs` |
| Master-passphrase change, and the recovery key it retires | `core/src/session.rs` |
| Onboarding key screen with three-word verification | `app/src/components/RecoveryKeyCard.tsx` |
| Recovery flow UI | `app/src/screens/RecoverScreen.tsx` |
| Keys and recovery settings | `app/src/components/SecuritySettings.tsx` |

**Exercised in a real browser, not inferred:** a vault was created, its recovery key written down, an
item saved, the vault locked, and then opened with the 24 words alone. The old passphrase was
refused afterwards; the new one opened the vault with the item intact and readable. A second
rotation was then run from the Keys page — generation 3 — and the item still opened.

**Why recovery re-keys rather than just letting you in.** Using the recovery key forces a new
passphrase, a new VEK, every item re-encrypted, and a new recovery key. Part V §3 gives the reason
and it is worth repeating: *if the recovery key was needed, it may have been needed because it was
exposed.* The split between `recover_begin` and `recover_finish` is what makes the second half
impossible to skip — the type returned by the first has no accessors and does nothing except be
finished.

**Why rotating a vault full of documents is still quick.** A document keeps the key generation its
body was sealed under. Rotation moves the 48-byte wrapping of its content key from the old FileKEK to
the new one and leaves the body alone. A 2 GB document costs the same to rotate as an empty one. The
old wrapping is useless afterwards: the FileKEK that made it comes from a VEK that no longer exists.

**A bug the tests caught before anyone could lose anything.** The first version of `recover_finish`
rotated a session with no records loaded — it re-encrypted an empty set and would have left every
item sealed under a key it had just destroyed. Silent, total data loss, on the one path a person
reaches when they have already lost something. `recover_finish` now takes the stored objects and
`Rotated::records` reports the count so a caller can check it against its own.

#### Done — backups and the restore drill (2026-09-28)

`sns-backup/1` is implemented, and the restore drill has been run for real.

```text
container = [ "SNSVBK", version, backup_id, vault_id, key_generation,
              kdf_params, salt_backup, nonce, ciphertext, checksum ]
```

Everything before `ciphertext` is public because a restore needs it to derive the key. Everything of
substance — the vault header, every record envelope, every document and its body — is inside the
seal. A stolen backup file tells its holder which vault it came from and roughly how big it is. Not
how many records, not their ids, not one filename. There is a test that greps the produced file for
its own contents and fails if it finds any.

**Three decisions worth stating, because each one was a choice:**

1. **The checksum sits outside the seal.** Poly1305 already authenticates the ciphertext, so a
   checksum inside would be decoration. Outside, it does something the AEAD cannot: it separates
   *this file is damaged* from *this passphrase is wrong*. At restore time, with someone's vault on
   the line, those are different sentences and must not collapse into one.
2. **The container has its own key**, derived from the passphrase given for the backup and the
   container's own salt — never the vault's salt, never the VEK. A backup is opened by somebody who
   may have nothing else left, so it must need nothing else. A test asserts that the same passphrase
   and the same salt still produce a different key from the vault's KEK.
3. **The whole vault header goes in verbatim**, rather than the spec's separate `wrapped_vek` and
   `wrapped_vek_recovery` fields. The header already contains both, plus the vault id, generation,
   KDF parameters and salt — so a restored header is byte-identical to the one backed up rather than
   reassembled and hopefully equivalent.

**The restore drill, run end to end in a real browser:**

| Step | Result |
|---|---|
| Exported a backup of the live vault | 762 bytes, one password |
| Deleted both IndexedDB databases — every trace of the vault in the browser | App offered "Create your vault" |
| Restored from the file alone | 1 password restored, reported the capture time |
| Wrong passphrase, first | Refused: "wrong passphrase" |
| Unlocked the restored vault | Password read back byte-identical |

**What the drill found that reading the code had not.** The only way into the restore screen was
from *inside an unlocked vault* — exactly backwards, since the person who needs a restore has usually
lost the device, the passphrase, or both. Restore is now reachable from the unlock screen and from
first-run setup. Logged as F-0010. This is the second time a drill has found something a passing test
suite did not; the rule added at L5 keeps earning its place.

#### Done — guarded items, guardians and device approval (2026-09-29)

| Piece | Where |
|---|---|
| Independent per-device Ed25519 + X25519 keys; retires L6's VEK-derived device keys | `core/src/device.rs` |
| Sealed boxes (X25519 → HKDF → XChaCha20-Poly1305) for the relay | `core/src/sealbox.rs` |
| Vault identity key (stable manifest signer) and guard key `GK`, wrapped in header v3 | `core/src/session.rs`, `core/src/header.rs` |
| Guarded items: per-item key `IK`, wrapped per guardian with `WK = HKDF(GK ‖ Z)`; recovery key as guardian of last resort (escrow wrap); dual control `WK = HKDF(GK ‖ Z_a ‖ Z_b)` | `core/src/guarded.rs` |
| Open-and-ratchet as one core operation: every opening re-wraps under fresh ephemeral keys | `core/src/session.rs` |
| Roster v2: role, X25519 key, `approved_by`, approval signature, encrypted name; standing computed by walking approval chains | `core/src/manifest.rs` |
| SAS device approval (six digits over both devices' fingerprints, the vault id and a nonce) | `app/src/vault/devices.ts`, `DevicesPanel.tsx` |
| Guardian mode — a browser that holds no vault, only a key pair and a scoped session | `screens/GuardianScreen.tsx`, `server/src/auth.js` |
| Relay: single use, 60-second expiry, sealed both ways, signed both ways | `server/src/routes.js`, `devices.ts` |
| Anti-fatigue: two-digit number matching, burst lockout (> 5 a minute), per-item prompts naming item, device and count | `devices.ts`, `GuardianScreen.tsx` |
| Guardian loss: the recovery key opens and un-guards every item wrapped to it | `session.rs`, `GuardiansPanel.tsx` |
| Tier A presence gate: passphrase re-entry before show/copy, default on, 5-minute grace | `vault.worker.ts`, `PresencePrompt.tsx` |
| Plaintext export with its four gates, all enforced in the worker | `vault.worker.ts`, `ExportPanel.tsx` |
| Opening an existing vault in a new browser (sign in and open) | `screens/SignInScreen.tsx` |

**The drill, run in four browsers on distinct origins** (a vault device A, a second device B, and
two guardians G1 and G2 — separate hosts, because cookies are scoped by host and not by port, so two
ports on one host share a session; the first attempt learned that the hard way):

| Step | Result |
|---|---|
| G1 paired with A; six digits compared on both screens | identical; guardian active |
| Guarding with one guardian | refused until the single point of loss was accepted explicitly |
| A asked G1; wrong digits typed on G1 | refused |
| Correct digits | A received the password; item revision advanced (ratchet) |
| Six forged relay requests | every one refused on G1; burst lockout tripped |
| B signed in from a fresh browser, opened the vault from the server | shown as *waiting for approval*; its guardian requests refused by G1 |
| B enrolled; A approved after comparing six digits | B approved in the signed roster |
| B asked G1 | G1 verified the chain B ← A to the device it paired with, showed the request; approved; B received the password; revision advanced and reached the server |
| Old device revoked from A | published; revocation visible on every device |
| G2 paired; an item guarded under dual control | one approval left the item shut; both opened it; still dual after the ratchet |
| Recovery key replaced; one item opened once by a guardian | that item moved to the new recovery key; the other was reported as still tied to the old one |
| "I've lost my guardians" with the 24 words | the moved item was opened and un-guarded with no guardian; the other was left alone and flagged |
| AT-64: dual control, one guardian approves and the other denies | nothing opened; "denied" on one guardian's log, "approved" on the other's |
| The same path after F-0029 | un-guarded, both guardians revoked, rotated to generation 2, new recovery key shown and verified |
| Presence gate | wrong passphrase refused; correct one revealed the password |
| Replace recovery key, change passphrase, rotate, export — each with a wrong passphrase | all four refused |

**What the drill found that 192 core tests and 77 server tests had not** — logged as F-0011 to F-0023, F-0028 and F-0029.
The worst: a pull could replace a newer local copy with the server's echo of this device's own
earlier push. That silently undid a guardian ratchet and then wedged every later push on a stale
revision — so approvals and revocations decided on that device never reached anyone. Also found:
three key operations (change passphrase, replace recovery key, rotate) that an unlocked screen alone
could perform, and a rotation that would adopt a mistyped passphrase as the new one; the guardian's
approval card collapsing to two pixels in a short window; and no background sync at all, so a device
learned it had been approved only when someone pressed *Sync now*.

**Deviations from the specification, each deliberate** — recorded in the master specification:

1. `WK` derives from the guard key `GK`, not the VEK, so guarded items survive VEK rotation. After a
   VEK exposure, the guardians are the only barrier left around guarded items.
2. The SAS covers both devices' key fingerprints (BLAKE3 over Ed25519 ‖ X25519), not the raw keys.
3. The presence gate uses passphrase re-entry. Platform biometrics (AT-62) need the desktop build.
4. A guardian shows the item title the requester claims. It cannot read the vault, so it cannot
   check the title; it can check that the request is signed by an approved device.

#### Done — face, fingerprint and authenticator codes for "confirm it's you" (2026-10-09)

The Tier A presence gate (Part IX §2) now offers three ways to confirm it is you before a password is
shown or a document is opened: the master passphrase (always), face or fingerprint (WebAuthn platform
authenticator with user verification required — Windows Hello, Touch ID, Android/iOS face unlock), and a
six-digit code from an authenticator app (RFC 6238 TOTP — Google/Microsoft Authenticator, Authy).

| Piece | Where |
|---|---|
| Per-device settings sealed under a guard-key subkey, bound to their label (new AAD tag `0x0E`) | `core/src/session.rs`, `core/src/aad.rs` |
| WebAuthn verification in the worker: one-time challenge, origin, rpIdHash, UP **and** UV flags, ES256/RS256 signature, signature counter | `app/src/vault/webauthn-verify.ts` |
| TOTP: ±1 step window, no reuse of a step, escalating wait after 5 wrong codes | `app/src/vault/totp.ts`, `presence-methods.ts` |
| Gate now also covers opening and downloading documents | `vault.worker.ts` (`fileRead`) |
| Setting up or removing a method needs the master passphrase; lasting changes (devices, guardians, keys) accept only the passphrase | `vault.worker.ts`, `PresencePrompt.tsx` |
| First web unit-test harness (vitest): RFC 6238 vectors, a software WebAuthn authenticator against the verifier, the F-0011/F-0031 sync rule, error wording — 21 tests, run in CI | `app/test/` |

**Exercised in a browser:** authenticator connected by QR/setup key; after lock and unlock, *Show* asked
for the code; a wrong code was refused; the right code revealed the password; the same code used again
was refused. **Not exercised:** face/fingerprint on real hardware — the test browser has no platform
authenticator. The verifier is covered by the unit tests; AT-62 stays open until it is run on a Windows
Hello / Touch ID machine.

**Deliberate limits.** These confirm presence only: they never unlock the vault and never replace the
passphrase for lasting changes. Settings are per device (scan the authenticator QR once per device).
TOTP is a deviation from Part IX §2, which lists biometrics only; it is added because it works on every
device, including ones with no biometric reader.

**Account hardening and install (2026-10-10 / 2026-10-12)** — closing the two gaps found against a public
"security checklist" review (account 2FA, database row-level security), plus installability on every OS.

| Piece | Where |
|---|---|
| Postgres row-level security on every vault table: a row is visible only when its vault belongs to `app.user_id`. Each authenticated request runs as **one transaction** with a transaction-local `set_config` — required because Neon's pooler is PgBouncer in transaction mode, where a session-level setting could leak to another user's query. Committed before the reply is sent; route-level `tx()` becomes a savepoint | `server/db/007_row_level_security.sql`, `server/src/db.js`, `server/src/app.js`; `test/rls.test.js` (4 tests) |
| Two-step sign-in for account-name sign-in: passphrase proof, then a 6-digit authenticator code. Ticket lives 5 minutes, 5 attempts; code steps cannot be reused; 10 single-use recovery codes stored as SHA-256 hashes; turning it off needs a current code. The TOTP secret is stored AES-256-GCM-encrypted under `SNS_TOTP_KEY` (production refuses to start without it). Passkey sign-in already proves possession and is not asked again | `server/db/008_two_step_sign_in.sql`, `server/src/twofactor.js`, `/v1/auth/2fa/*`; `test/twofactor.test.js` (7 tests); `SecondStep.tsx`, `TwoStepCard.tsx` |
| Installable app (PWA) on Windows, macOS, Linux, Android, iOS: manifest, icons (incl. maskable), safe-area insets, a service worker that caches the app shell only — **never** `/api/` — network-first for the page so releases arrive at once | `app/public/`, `app/index.html`, CSP `manifest-src 'self'` in `vite.config.ts` and `deploy/Caddyfile` |

**Status:** server pieces tested (82 + 7 tests, migrations 007/008 applied to the demo database). Client
build, typecheck and unit tests pass. Two-step sign-in browser run-through and install/offline check:
recorded below once run.

**Still open at L7**

- AT-62 (biometric presence) and AT-63 (FIDO2 `prf` guardian): need hardware this environment does
  not have. Not claimed.
- AT-59's alert on every device (F-0030) and AT-60's "matches the actual request" (F-0025) are not
  met as written.
- The guardian-loss drill on clean machines, as the gate wording requires.
- Worker-level client tests with a storage stub (F-0024; the vitest harness and the sync-rule tests
  exist since 2026-10-09).
- REAL data waits for the independent review — rule 7, unchanged.

---

#### L8 — Release engineering

**Build:**
- Signed releases on all platforms, HSM-held keys, two-person authorization
- Pinned update channel, downgrade protection, revocation list
- SBOM, SLSA provenance, reproducible builds where achievable
- Compromise-response procedure written and rehearsed
- Binary mitigation verification in CI

**Defends against:** a malicious update — the one attack that defeats every other control by stealing keys from the client.

**Exit gate:** AT-26, AT-27, AT-39, AT-45 pass. A revocation drill completes.
**Data class:** **REAL**

**Status (2026-10-08): WEB PART STARTED.** The level cannot close before the desktop build exists: signed
releases, HSM-held keys and a pinned update channel are desktop controls. What applies to the web build now:

| Piece | Where | State |
|---|---|---|
| CI on every push and PR: core tests + clippy (native and wasm), web production build + hygiene, server tests on fresh PostgreSQL as the least-privilege role | `.github/workflows/ci.yml` | written; runs on first push |
| Actions pinned to commit SHAs, read-only token, pinned toolchains | same | written |
| Dependency audit — RustSec, npm (shipped: any severity; build tools: high+) | same | written; local run clean after one dev-only fix (`source-map-js`) |
| SBOM — CycloneDX for web app, server, core | same | written |
| Dependency update proposals (cargo, npm, actions) | `.github/dependabot.yml` | written |
| Production host config with the headers a `<meta>` CSP cannot send (`frame-ancestors`, HSTS, COOP/CORP, no-store on `index.html`) | `deploy/Caddyfile` | written; not yet deployed |
| Release checklist, bundle hashes, compromise-response procedure | `src/docs/RELEASE.md` | written; **not rehearsed** |
| Vulnerability reporting policy | `SECURITY.md` | written |

Still open for L8: the revocation drill (gate), AT-26/27/39/45, everything desktop.

---

#### L9 — Sustained assurance

Not a build phase. An operating state.

- Independent cryptographic review closed, findings resolved
- Independent penetration test closed, findings resolved
- Full Section 3 production readiness gate signed off
- Public bug bounty open
- Quarterly: restore drill, port scan, dependency audit, fuzz corpus refresh
- Annually: cryptographic re-review, penetration re-test, threat-model re-review
- Threat model re-reviewed on every trigger in Part I §7 of the master specification

**Data class:** **SENSITIVE** — client documents and privileged material permitted here and nowhere earlier.

---

### The ladder at a glance

| Level | Ships | Strongest attacker defended | Data class |
|---|---|---|---|
| L0 | Specification | — | none |
| L1 | Simple local password vault | File thief | SYNTHETIC |
| L2 | Key discipline | Memory scraper, crash forensics | SYNTHETIC |
| L3 | Local hardening | Stolen locked device, clipboard harvester | THROWAWAY |
| L4 | Documents | Metadata fingerprinting, temp-file recovery, malicious documents | THROWAWAY |
| L5 | Server + sync | DB theft, passive server, network, account takeover | LOW |
| L6 | **Integrity** | **Actively malicious server** | LOW |
| L7 | Recovery + guarded items | Data loss; bulk exfiltration from an unlocked endpoint | REAL |
| L8 | Release engineering | Malicious update | REAL |
| L9 | Sustained assurance | Everything above, over time | SENSITIVE |

---

### Rules for climbing

1. **No level starts before the previous level's exit gate closes.** The gate is the acceptance tests, not an opinion.
2. **No level's tests are ever removed.** L6's gate includes every test from L1–L5. The suite only grows.
3. **The data class ceiling is enforced in the binary**, not in a policy document.
4. **The red-team pass runs at every level** (Section 3). A level with an open Critical or High finding does not close, regardless of test status.
5. **Regressions demote.** If a merge breaks an L3 test, the build is L2 until it is fixed, and the banner says so.
6. **L5 must be shipped with its weakness stated.** A vault that has not yet reached L6 does not get to imply it resists a malicious server.
7. **REAL data waits for the independent review.** Not for L7 being feature-complete — for the review closing.
8. **A level that has a user-facing path does not close until that path has been run by a human or a
   browser, end to end, against the real database.** Added at L5, having been taught it twice in one
   afternoon: F-0001 and F-0002 were both High, both in shipped code, and both sat underneath a
   fully green suite. A test harness that drives the server in-process shares the client's
   assumptions, so it cannot catch the places where client and server disagree.

### Mapping to Part XVI

The ladder is the same work as the phase roadmap, ordered by attacker strength rather than by component. Phase 0 = L0. Phases 1–2 = L1–L3. Phase 3 = L4. Phase 5 = L5–L6. Phases 4 and 6 = L7. Phase 7 = L8. The production readiness gate = L9. Phase 8 features are all post-L9 and each carries its own threat-model review.



<div style="page-break-after: always"></div>

# 2. Phase Roadmap by Component

---

Each phase has an exit gate. A phase is not complete until its gate passes, and no phase starts before the previous gate closes. This is the difference between a security product and a product with security features.

---

### Phase 0 — Specification freeze

**No code in the cryptographic path is written before this gate closes.**

- [x] Threat model with named adversaries and a threat→control→test matrix — **Part I** of the master specification
- [x] Cryptographic spec: primitives, key hierarchy, pinned Argon2id parameters, AAD construction, record format, STREAM file format, padding — **Part II**
- [x] Authentication, device identity and the SAS approval ceremony — **Part III**
- [x] Sync integrity: signed Merkle manifest, verification checks V1–V11, fork detection — **Part IV**
- [x] Backup and recovery protocol, specified fully rather than deferred — **Part V**
- [x] Metadata privacy classification and the honest leak inventory — **Part VI**
- [x] Document vault: per-file keys, chunking, padding, viewing, temp-file policy — **Part VII**
- [x] Client hardening: key confinement to Rust, lock state machine, clipboard, untrusted input — **Part VIII**
- [x] Supply chain and update security — **Part X**
- [x] Security acceptance tests, written before the code they test — **Part XIV of the master specification**
- [x] Compliance posture and data map — **Part XV**
- [x] Server and infrastructure spec — **Part XI**
- [x] Step-up authentication, guarded items and dual control — **Part IX**
- [x] Data model and API spec — **Part XII**, **Part XIII**

**Gate:** every document above reviewed and frozen. Changes from here need a version bump and a migration plan.

---

### Phase 1 — Cryptographic core (Rust)

Build `vault_core` first, standalone, with no UI and no server.

- Argon2id, HKDF, XChaCha20-Poly1305, Ed25519, BLAKE3 wired to reviewed libraries
- Canonical CBOR encoder/decoder with strict limits
- AAD builder for all eleven context tags, with encode/decode symmetry tests
- Key hierarchy, key wrapping, `Zeroize` + `mlock` key types
- Record encrypt/decrypt with padding
- STREAM file encrypt/decrypt with bounded memory
- Merkle tree and manifest signing/verification
- `#![forbid(unsafe_code)]`

**Gate:** AT-07 to AT-13, AT-35 to AT-38 pass. Fuzz targets running clean for 24 h. No UI, no network.

---

### Phase 2 — Local vault

- Vault creation, unlock, lock state machine, all lock triggers
- Local encrypted SQLite store
- Password record CRUD, folders, tags — all encrypted
- Rust-resident search index
- Password and passphrase generator with rejection sampling
- Local unlock backoff in OS secure storage
- Minimal UI; strict IPC boundary

**Gate:** AT-20, AT-41, AT-42 pass. A filesystem sweep finds no plaintext. IPC instrumentation (AT-25) shows no key material crossing.

---

### Phase 3 — Documents

- Streaming import/export with Padmé padding
- Per-file FCK wrapping
- `snsvault://` protocol handler and in-app viewers (PDF.js, images, text, Office-to-PDF)
- External-open flow with the tracked temp directory and the reaper
- Sandboxed thumbnail and text-extraction worker
- Document search folded into the index
- Version history

**Gate:** AT-15, AT-16, AT-17, AT-44 pass. Filesystem snapshots before, during and after prove the temp-file claims.

---

### Phase 4 — Desktop platform integration

- Tauri packaging for Windows, macOS, Linux
- OS secure storage for device keys and backoff state
- Device identity generation
- Clipboard controls with platform exclusion flags
- FDE detection and the honest warning
- Biometric unlock (VEK wrapped by a platform key requiring user presence — never the passphrase)
- Build hardening and mitigation verification

- Tier A presence gate (Windows Hello, Touch ID, BiometricPrompt, FIDO2)

**Gate:** AT-23, AT-24, AT-45, AT-62 pass on all three platforms.

---

### Phase 5 — Server and sync

- Fastify API, Zod validation, PostgreSQL, least-privilege role
- WebAuthn registration and assertion, opaque sessions
- Device enrolment with the SAS ceremony
- Signed manifest publication and verification
- Head attestations and fork detection
- Encrypted object sync; resumable chunked uploads to object storage
- Conflict UI
- Audit events
- Infrastructure hardening

**Gate:** AT-08 to AT-14, AT-18, AT-19, AT-21, AT-28, AT-46 to AT-50, AT-53, AT-54 pass. An adversarial-server test harness that attempts substitution, rollback, withholding and forking is part of CI.

---

### Phase 6 — Backup, recovery and rotation

- `sns-backup/1` container, versioned generations
- Recovery key generation, verification, and the full recovery flow
- Mandatory VEK rotation on recovery and on device revocation
- Master password change (cheap re-wrap)
- Restore, including the rollback-awareness step
- Post-rotation backup handling
- Automated restore drill tooling

**Guarded items** ship here, because their failure mode is recovery's problem:

- Guardian enrolment (FIDO2 `prf` key, second desktop; mobile guardian follows in Phase 8)
- Per-item key splitting, wrap/reveal/ratchet, sealed relay, dual control
- Anti-fatigue controls: number matching, burst lockout, per-item prompts
- Guardian loss paths, including recovery-key downgrade with forced rotation

**Gate:** AT-31, AT-32, AT-33, AT-51, AT-52, AT-55 to AT-61, AT-63, AT-64 pass. A restore drill completes on a clean machine, and a guardian-loss drill completes end to end.

---

### Phase 7 — Release engineering

- Signed releases on all platforms, HSM-held keys, two-person authorization
- Pinned update channel with downgrade protection and a revocation list
- SBOM, SLSA provenance, reproducible builds where achievable
- Compromise-response procedure written and rehearsed

**Gate:** AT-26, AT-27, AT-39 pass. A rehearsed revocation drill completes.

---

### 🔒 Production readiness gate — before any real credential or client document

See **Section 3** below. Every item, no exceptions, no partial credit.

---

### Phase 8 — Extended features (post-GA only)

Each carries its own threat-model review before work starts.

| Feature | Added risk | Prerequisite |
|---|---|---|
| Secure notes, cards, API keys, identity records | Low — same record model | — |
| Password health: reuse, weakness, age | Low — fully local | — |
| Breach checking | Medium — a network channel touching password-derived data | k-anonymity design review; offline corpus offered as the zero-leak option |
| Browser extension + autofill | **High** — phishing, cross-origin fill, a second key surface | Dedicated spec: eTLD+1 via the Public Suffix List, no substring matching, user gesture required, native messaging to the desktop core, no separate vault in the extension |
| Mobile (iOS, Android) | Medium — new platforms, new storage, new lifecycle | Platform security review; Secure Enclave / StrongBox |
| Sharing between users | **Very high** — multi-party key management | Full re-review of the threat model. Per-item keys wrapped to recipient public keys; the server must remain unable to read shared items |
| Ethical walls / matter-scoped access | High — depends on sharing | After sharing |
| Emergency access | **Very high** — every simple design is a backdoor | Dedicated security review, or ship nothing |
| Shamir-split recovery | High — multiplies share-leak surfaces | Dedicated review |
| Transparency-log pinning of the manifest chain | Low — strengthens fork detection | — |

**Nothing in Phase 8 ships before the production readiness gate closes.** A convenience feature is never allowed to weaken the threat model — that rule is in **Part I** of the master specification §7 and it is the one that products in this category most often break.



<div style="page-break-after: always"></div>

# 3. Production Readiness Gate

---

**SNS Vault must not hold a real credential or a real client document until every item below is complete.** No partial credit, no "mostly done", no shipping ahead of the independent review.

---

### 1. Cryptography

- [ ] **Part II** frozen and implemented exactly as written
- [ ] **Independent cryptographic review by a qualified external reviewer, completed, with findings resolved**
- [ ] Known-answer vectors pass for every primitive (AT-34)
- [ ] AAD binding verified for all eleven context tags (AT-08, AT-09)
- [ ] Nonce uniqueness verified over 10⁷ operations (AT-35)
- [ ] STREAM truncation and reordering resistance verified (AT-12, AT-13)
- [ ] Key wrapping and unwrapping verified across every rotation path (AT-37)
- [ ] Format migration verified against fixtures of every historical version (AT-38)
- [ ] Argon2id cost measured on reference hardware and at or above the pinned profile (AT-05)

### 2. Integrity against a malicious server

- [ ] Substitution, rollback, withholding and fork attacks all fail against a live adversarial-server harness (AT-08 to AT-11)
- [ ] The adversarial-server harness runs in CI, not only once by hand
- [ ] Manifest verification V1–V11 implemented in full, with no check skippable by configuration
- [ ] `last_seen_counter` and `last_seen_envelope_hash` confirmed to live in OS secure storage
- [ ] Integrity failure produces a hard stop with a named check, never a retry and never a toast

### 3. Client

- [ ] IPC instrumentation proves no key material crosses into JavaScript (AT-25)
- [ ] Every lock trigger reaches LOCKED, including the crash path (AT-20)
- [ ] Crash, swap and hibernation scans find no key material (AT-24)
- [ ] Temp-file claims proven by filesystem snapshots in both viewing paths (AT-17)
- [ ] Clipboard verified on Windows (history + cloud), macOS and Linux (AT-23)
- [ ] Unlock backoff survives restart and clock rollback (AT-41)
- [ ] Fuzzers clean for 24 h on the CBOR parser, STREAM reader, backup parser and manifest verifier (AT-43)
- [ ] Malicious document corpus contained by the sandboxed worker with no egress (AT-44)
- [ ] Binary mitigations verified on every shipped artifact (AT-45)
- [ ] FDE detection and warning working on all three desktop platforms

### 4. Server and infrastructure

- [ ] **Independent penetration test completed, findings resolved**
- [ ] IDOR sweep clean across every object endpoint (AT-46)
- [ ] Web security suite clean above informational (AT-28)
- [ ] External port scan shows only 443/80 (AT-53)
- [ ] Database role proven least-privilege; DDL and cross-schema denied (AT-54)
- [ ] `manifest_counter` monotonicity enforced by a database constraint, verified
- [ ] Egress allowlist in place and verified
- [ ] Secrets in a managed store; `gitleaks` clean; log allowlist verified (AT-40)
- [ ] Monitoring and alerting live for every signal in **Part XI** §8

### 5. Backup and recovery

- [ ] Recovery flow end to end, including forced VEK rotation and roster reset (AT-31)
- [ ] Backup containers contain no plaintext; corruption detected before restore (AT-32)
- [ ] **A restore drill completed on a clean machine from the oldest retained generation** (AT-33)
- [ ] Post-rotation backup handling verified (AT-51)
- [ ] Restore rollback-awareness verified (AT-52)
- [ ] Recovery key verification step present in onboarding and not skippable
- [ ] The total-loss acknowledgement screen present and confirmed

### 6. Supply chain and updates

- [ ] Dependency audit clean; SBOM generated and signed (AT-26)
- [ ] High-risk dependency reviews written and recorded
- [ ] Release signing with HSM-held keys and two-person authorization, verified
- [ ] Update client rejects unsigned, mis-signed, downgraded and revoked artifacts (AT-27)
- [ ] Revocation list mechanism implemented and drilled
- [ ] Compromise-response procedure written and rehearsed end to end
- [ ] Outbound destinations limited to the API host and the pinned update host (AT-39)

### 7. Data protection and disclosure

- [ ] Data map in **Part XV** verified against a real operator export (AT-30)
- [ ] Canary sweeps clean across database, object storage, filesystem and traffic (AT-01 to AT-04)
- [ ] Metadata leak inventory verified: nothing in class E appears in plaintext anywhere (AT-15)
- [ ] Padding verified to collapse distinct sizes into buckets (AT-16)
- [ ] DPIA completed
- [ ] Breach-response procedure written, with the ciphertext-versus-metadata assessment documented
- [ ] Privacy policy matches the data map exactly — no marketing claim exceeds what the tests prove

### 8. Product honesty

Every claim the product makes must map to a passing test. Specifically, the UI and the marketing must state:

- [ ] What happens if the user loses both the master passphrase and the recovery key
- [ ] That a revoked device retains what it already read, and that affected credentials must be changed
- [ ] That malware on an unlocked endpoint defeats the vault
- [ ] That the operator can see activity metadata even though it cannot see content
- [ ] That external-open writes a decrypted copy to disk for the duration
- [ ] That documents are not scanned for malware
- [ ] That full-disk encryption is a deployment requirement, not an optional extra
- [ ] That a single-device vault cannot detect a fork

**Any claim that cannot be tested is removed from the marketing rather than softened.**

---

### Sign-off

| Role | Name | Date | Signature |
|---|---|---|---|
| Cryptographic reviewer (independent) | | | |
| Penetration tester (independent) | | | |
| Engineering lead | | | |
| Product owner | | | |

No sign-off is delegable. No item is waivable by the product owner alone.



<div style="page-break-after: always"></div>

# 4. Findings Log

---

Every finding from any source — purpose-built harness, the `vault-breaker` agent, an off-the-shelf
tool, or a human reviewer — is logged here. See **Part XVI** for the program and the
severity definitions.

A finding without a regression test is a finding that comes back. The `Regression test` column is
not optional, and a finding is not closed until that test exists and runs in CI.

### Open

| ID | Date | Level | Source | Severity | Summary | Spec part | Owner | Regression test |
|---|---|---|---|---|---|---|---|---|
| F-0030 | 2026-09-29 | L7 | human:build | Medium | AT-59 asks for an alert on **every device** when a guardian trips its burst lockout. Today the guardian locks out and says so on its own screen; the vault devices are not told. | IX §3 | build | — |
| F-0024 | 2026-09-29 | L7 | human:build | Low | *(2026-10-09: harness added — vitest, 21 tests incl. the sync rule; remaining: worker-level tests with a storage stub.)* The web client has no unit-test harness. The conflict rule that fixed F-0011 (`localVersusRemote`, and the settling of pending objects the server already holds) is covered by the browser drill only. It is exactly the kind of logic that regresses quietly. | IV | build | — (needs a harness) |
| F-0025 | 2026-09-29 | L7 | human:build | Info | A guardian shows the item title the requesting device claims. The guardian holds no vault and cannot check it; it does check that the request is signed by an approved device, sealed to it, fresh and single-use. A compromised approved device could ask for "Gym locker" and open "Brokerage". Number matching does not help — the digits are shown by the same device. | IX §3 | build | — |
| F-0026 | 2026-09-29 | L7 | human:build | Info | Guarded items protect what is **not opened** on a compromised device. An item opened there is seen there; and the ratchet re-wraps it to the current guardian set, which includes any guardian added since. With F-0014 closed, adding a guardian needs the passphrase — which malware resident on the device can capture. Recorded so nobody reads more into the feature than it gives. | IX §3 | build | — |
| F-0027 | 2026-09-29 | L7 | human:build | Low | Edit conflicts resolve as *server's copy wins*: when two devices change the same item from the same revision, the second device's change is discarded and reported ("changed on another device at the same time"). Nothing is merged. Honest, not good; a merge or a kept-both copy is a later job. | IV | build | — |
| F-0007 | 2026-09-28 | L6 | human:build | Info | The security review that closed F-0004 to F-0006 was done by the author of the code. It is the weakest kind of review there is. No external audit, no coverage-guided fuzzing, and no adversarial harness in CI yet. REAL data still waits for the independent review, per rule 7. | XVI | build | — |
| F-0003 | 2026-09-25 | L5 | human:build | Info | The browser half of the WebAuthn ceremony has still never executed — this environment has no platform authenticator. The server half is tested against a software authenticator, and the account-key path now covers sign-in end to end, so L5 is not blocked on it; but `passkey.ts` remains unexercised code. | III §1 | build | — |

**F-0004 to F-0006 were found by reading the code adversarially after L6 was working — asking of each
boundary "what does this let the other side choose?" rather than "does this work?". F-0001 and F-0002
were found by running it. Both kinds of looking were necessary; neither found the other's bugs.**

**The entries below were found by running the thing, not by reading it.** Both had a full green
test suite standing over them. That is the argument for the end-to-end run being a gate item rather
than a nice-to-have.

### Closed

| ID | Date found | Date closed | Level | Severity | Summary | Fix | Regression test |
|---|---|---|---|---|---|---|---|
| F-0033 | 2026-10-08 | 2026-10-08 | L7 | High | **A new account never synced on its own.** Creating an account (or signing in) inside an unlocked vault did not put the vault on the server; background sync skipped that step, so nothing synced until someone happened to press *Sync now*. Found in a first-time-user run-through. | Signing in or creating an account registers the vault on the server and syncs at once; background sync registers it if needed. | The run-through: account created, home checklist showed it synced without a button press |
| F-0034 | 2026-10-08 | 2026-10-08 | L7 | Medium | *Edit* on a password showed the raw code `PRESENCE_REQUIRED` when the screen-lock check was due, instead of asking for the passphrase. | Edit now asks for the passphrase, then opens the editor. | The run-through |
| F-0035 | 2026-10-08 | 2026-10-08 | L7 | Low | Errors reached people in the core's own words — "vault integrity check V5 failed", "invalid input: …", lowercase fragments. | One translator (`src/app/src/vault/friendly.ts`) turns every worker error into a sentence that says what happened and what to do; codes are kept for the screens that act on them. | The run-through: a wrong passphrase reads "That passphrase doesn't open this vault. Check Caps Lock and try again." |
| F-0031 | 2026-09-29 | 2026-09-29 | L7 | Critical | **A vault-key rotation never reached any other device.** Rotation re-encrypts every object at the same revision (a rotation is not an edit; a document's revision is bound into every chunk). The server orders objects by revision alone, so it refused the new copies as stale — and after F-0011 the client treated them as already uploaded. The server was left with the new header and objects sealed under the destroyed key; other devices never adopted the new header at all. Any device opening the vault after a rotation reported *"1 stored item(s) failed their integrity check"*. Reported by the owner. | Objects are ordered by (revision, key generation) on the server (migration `006`) and in the client; a pending object counts as uploaded only if the server holds the same bytes; at unlock a device adopts a newer server header of the same vault that its passphrase opens, and re-pulls; a device still on a retired key refuses to sync rather than push unreadable copies. | `server/test/api.test.js` — "accepts a rotation's rewrite at the same revision, and never the reverse"; drill: device C at generation 2 opened cleanly after A rotated to 3 |
| F-0032 | 2026-09-29 | 2026-09-29 | L6 | High | Integrity check V5 compared the server's manifest generation with the device's *own* key generation. Straight after a rotation the device is one ahead of every manifest on the server, so the device that rotated refused the latest manifest as a rollback and could never publish the first manifest of the new generation. | V5's floor is the generation of the last manifest this device verified, read from its own stored copy. | `core/src/manifest.rs` — "key_generation_is_checked_against_the_last_manifest_seen" |
| F-0028 | 2026-09-29 | 2026-09-29 | L7 | Medium | Roster names were sealed under a VEK subkey, so the first rotation turned every device and guardian into a nameless entry — permanently, for any that were revoked or offline — and the seal reused the `0x0C` AAD tag. | Names are keyed from the guard key, which survives rotation, under their own tag `0x0D`. | `tests/guarded_items.rs` — "device_names_survive_a_vault_key_rotation" |
| F-0029 | 2026-09-29 | 2026-09-29 | L7 | High | **"I've lost my guardians" left the lost guardians in the roster.** It un-guarded what the recovery key could open and stopped there: no rotation, no new recovery key, and every item guarded afterwards was still wrapped to the lost devices — and to whoever now held them. AT-61 requires the rotation and the roster reset. | The path now checks the passphrase, un-guards, revokes every guardian, rotates the vault key and issues a new recovery key, and warns first about items still tied to an older recovery key. | The drill: 1 item un-guarded, 2 guardians revoked, generation 1 → 2, new words verified |
| F-0011 | 2026-09-29 | 2026-09-29 | L7 | Critical | **A pull could undo this device's own newer changes, then wedge sync for good.** A device's cursor trails its own pushes, so the next pull can return the device's own earlier copy. That copy was admitted over a newer local one — silently reverting a guardian ratchet — and the push that followed resent the old revision, which the server refuses as stale on every attempt. Roster approvals and revocations publish after the push, so everything the device decided afterwards stayed local forever. | The pull never replaces a newer local copy; same-revision echoes count as confirmed; a same-revision remote copy of a locally changed object wins and is reported as a conflict (F-0027); pending objects the verified server state already holds are settled instead of resent. | The drill: a guardian-approved open on B reached the server at the next revision and was not reverted (F-0024 for the missing unit test) |
| F-0012 | 2026-09-29 | 2026-09-29 | L7 | High | **Change passphrase and Replace recovery key needed no passphrase.** Anyone at an unlocked, unattended screen could issue themselves fresh recovery words — a complete second way in — while voiding the owner's; or change the passphrase, which also retires the recovery key, and lock the owner out. | Both now require the current passphrase, checked in the worker. The single exception is the first recovery key of a vault created seconds earlier in the same session. | The drill: wrong passphrase refused on both |
| F-0013 | 2026-09-29 | 2026-09-29 | L7 | High | **Rotation adopted whatever was typed as the new passphrase.** The form said "Confirm your current passphrase", but the value was used to wrap the new vault key without being checked. A typo became the new passphrase with no warning — a lockout for an honest user, and a free passphrase change for anyone else. | The worker verifies the typed passphrase against the current one before rotating. | The drill: a one-letter typo refused, generation unchanged |
| F-0014 | 2026-09-29 | 2026-09-29 | L7 | Medium | Approving a new device and adding a guardian were possible from an unlocked screen alone. Both grant lasting trust. | Both now need the passphrase entered in the last five minutes, independent of the reveal-gate setting; the screen asks for it and then carries on. | The drill: prompt shown before pairing; pairing continued after it |
| F-0015 | 2026-09-29 | 2026-09-29 | L7 | High | **The guardian could not see the request it was meant to approve.** In a window shorter than the page, the scrolling flex column shrank the approval card — which has `overflow: hidden` — to its two-pixel border. The guardian showed "Listening" and an activity log, and no request. | Children of scrolling flex columns no longer shrink. | The drill, at 800×600 |
| F-0016 | 2026-09-29 | 2026-09-29 | L7 | Medium | Nothing synced unless someone pressed *Sync now*. A device learned it had been approved, a revocation reached the others, and a ratchet reached the server only on a manual sync; a sync requested while another ran was dropped. | Sync on unlock and every minute while open, one at a time, with a follow-up run when one is asked for mid-flight. | The drill: approval and ratchet arrived without a manual sync |
| F-0017 | 2026-09-29 | 2026-09-29 | L7 | Medium | Every sync minted a new manifest, even with nothing changed: the device's name is sealed with a fresh nonce each time, so the roster always looked different. With background sync that would be one signed manifest per device per minute. | Names are compared as plaintext; a sync that changes nothing publishes nothing and attests the current head, reusing its existing attestation (the server rightly refuses a second statement for the same counter). | The drill: counter unchanged across fifteen minutes with two devices open |
| F-0018 | 2026-09-29 | 2026-09-29 | L7 | Low | Sync errors were recorded and never shown — which is how F-0017's attestation refusal went unnoticed at first. | The Sync page shows the last error and refreshes itself. | — |
| F-0019 | 2026-09-29 | 2026-09-29 | L7 | Low | Approving a device replaced its own name with a blank or with the enrolment's generic platform, "web". | An approval changes keys, role and signature; name and platform stay the device's own. | The drill |
| F-0020 | 2026-09-29 | 2026-09-29 | L7 | Low | Revoking a device and removing a guardian — both permanent — happened on a single click. | Both ask once more, and removing the last guardian says the guarded items will then need the recovery key. | — |
| F-0021 | 2026-09-28 | 2026-09-28 | L7 | Medium | A relay request whose answer had already been collected reported "waiting" on the next poll, so the requester waited out the full minute. | The fallback query only reports requests that are unanswered and unexpired. | `server/test/guardians.test.js` |
| F-0022 | 2026-09-28 | 2026-09-28 | L7 | High | Every guardian pairing was refused: the server compared its own row id for the vault with the cryptographic vault id, which are never equal. The check added nothing — the six digits already cover the vault id. | Removed, with the reason in the code; the account is still checked. | `server/test/guardians.test.js` — "account with no vault → 404" |
| F-0023 | 2026-09-28 | 2026-09-28 | L7 | High | A new browser had no way to open an existing vault — only create, restore or recover. Multi-device was unreachable without a backup file. | "I already have a vault — sign in and open it here". | The drill: B opened the vault from the server alone |
| F-0001 | 2026-09-25 | 2026-09-25 | L5 | High | The session cookie was named `__Host-sns_session` in every environment. A browser **refuses to store** a `__Host-` cookie that is not `Secure`, and development runs over plain HTTP — so no browser ever kept a session. Every test passed regardless, because `fastify.inject` does not enforce cookie rules. | The prefix is used exactly when the cookie is `Secure`: `__Host-` in production, plain name otherwise, with `assertCookieName()` failing at startup if the two ever disagree. | `test/api.test.js` — "refuses to start with a cookie name the browser would reject" |
| F-0010 | 2026-09-28 | 2026-09-28 | L7 | High | **Restore was only reachable from inside an unlocked vault.** The entry point for recovering a backup sat in the vault's own settings, so it worked for someone who could already open their vault and was unreachable for someone who could not — which is the entire population the feature exists for. Found by running the restore drill, not by reading the code. | Restore is now offered on the unlock screen and on first-run setup, alongside the recovery-key route. | The drill itself: a vault was destroyed locally and restored from the file with nothing else present |
| F-0008 | 2026-09-28 | 2026-09-28 | L7 | Critical | **Recovery would have destroyed the vault it recovered.** `recover_finish` rotated a session that had no records loaded: it re-encrypted an empty set, then wrote a header naming a new generation whose key had just replaced the one every stored envelope was sealed under. Every item would have become permanently unreadable, on the one path a user reaches only after they have already lost their passphrase. | The recovery and rotation entry points now take the stored objects explicitly and load them before rotating, and `Rotated::records` reports how many were re-encrypted so the caller can compare it with its own count. | `tests/recovery_and_rotation.rs` — "a_recovery_key_opens_a_vault_whose_passphrase_is_gone" and "the_new_recovery_key_from_a_rotation_works" |
| F-0009 | 2026-09-28 | 2026-09-28 | L7 | Low | The onboarding checkbox still said there was "no recovery at this build level" after recovery keys shipped. Not exploitable, but a security product that misdescribes its own guarantees has spent something it cannot easily earn back. | Replaced with the statement Part V §5 actually requires: losing *both* the passphrase and the recovery key means the vault cannot be opened by anyone. | — |
| F-0004 | 2026-09-28 | 2026-09-28 | L6 | High | **The server chose how hard the user's account key was to guess.** The client derived its account identity key under whatever Argon2id parameters the server proposed. A hostile or compromised server could hand out the bare floor (64 MiB, 1 lane) instead of 256 MiB/4, permanently weakening every account it created against offline guessing, with nothing visible to the user. The floor stopped the worst case; it did not stop this one. | Registration now refuses parameters below the client's own policy, which comes from the core (`accountKdfPolicy`) rather than from the wire. Sign-in still accepts the account's stored parameters, since a mismatch there would lock out the owner rather than protect them. | `vault.worker.ts` — the registration path throws before any derivation |
| F-0005 | 2026-09-28 | 2026-09-28 | L6 | Medium | **An unbounded attestation list was free CPU.** `/v1/attestations` returned every row, and each one costs the client an Ed25519 verification before feeding a quadratic fork comparison. A server with database access could return thousands and stall every sync. | `LIMIT 128` on the server, and the client caps at 64 before verifying anything — it does not trust the row count to be the number of real devices. | `test/manifest.test.js` — "caps how many attestations one response can carry" |
| F-0006 | 2026-09-28 | 2026-09-28 | L6 | Medium | **Sign-in leaked which account names exist, by timing.** An unknown name returned before any signature verification; a real name ran an Ed25519 verify first. The messages were identical and the decoy salt was carefully stable, and the clock gave it away anyway. | The unknown-account path now verifies against a fixed dummy public key, so both paths do the same work before the same refusal. | `test/accountkey.test.js` — "spends the same work rejecting an unknown name as a wrong passphrase" |
| F-0002 | 2026-09-25 | 2026-09-25 | L5 | High | Object ids were spelled two ways. The core rendered them as bare 32-hex; the API validated `uuid` and stored them in a `uuid` column. **Every real push failed validation**, and had it not, the server would have returned a different spelling than it was given. Invisible to the server suite, which generated its own ids with `randomUUID()`. | One canonical spelling: `id_to_text` emits a hyphenated UUID, `id_from_text` still accepts the old form so existing vaults open, and local storage migrates a key on first read. | `core/src/record.rs` — "object_ids_have_one_spelling"; and the end-to-end run itself |

### Entry template

```
### F-0001
- Date:        2026-__-__
- Level:       L_
- Source:      harness | vault-breaker | tool:<name> | human:<name>
- Severity:    Critical | High | Medium | Low | Info
- Confidence:  CONFIRMED | PLAUSIBLE
- Where:       path/to/file.rs:123
- Invariant:   which of the 10 core invariants, or which spec section
- Scenario:    concrete inputs and state -> concrete wrong outcome
- Proof:       command run + actual output, or the code path traced
- Fix:         what changed
- Regression:  tests/security/... (test name)
- Status:      open | fixed | accepted-risk (with written justification and approver)
```

An `accepted-risk` entry requires a named approver and a sentence saying why the risk is acceptable
against the threat model. "We ran out of time" is a valid reason to write down; it is not a valid
reason to leave undocumented.



<div style="page-break-after: always"></div>

# 5. Dependency Reviews

---

Every high-risk dependency (see `08_SUPPLY_CHAIN_AND_UPDATES.md` §1) requires a written review here
before adoption and on every major-version bump.

### Template

```
### <package> <version>
- Reviewed by:        <name>, <date>
- Role in the system: <what it does, which trust boundary it sits on>
- Maintenance:        <maintainers, release cadence, funding, bus factor>
- Audit history:      <external audits, CVE history>
- unsafe / build.rs / postinstall: <findings>
- Transitive additions: <count and notable ones>
- Alternatives considered: <what else, why not>
- Decision:           adopt | adopt with constraints | reject
- Constraints:        <pinning, vendoring, sandboxing, wrapper API>
```

### Reviews

### bip39 3.0.0

- Reviewed by:        build team, 2026-09-28
- Role in the system: the BIP-39 English wordlist and its checksum, used to render and parse the
                      24-word recovery key (Part V §2). It touches no key material — entropy in,
                      words out, and back — but a defect in the wordlist or the checksum would make
                      recovery keys silently wrong, which is the worst failure mode this project has.
- Maintenance:        rust-bitcoin, the organisation behind the `bitcoin` crate. Steady releases and
                      wide use in wallet software, where a wordlist bug is catastrophic and would be
                      found quickly.
- Audit history:      no dedicated audit. The mitigating factor is the shape of the problem: BIP-39
                      has fixed published test vectors, and the crate is used by software holding
                      real funds. A wrong wordlist is not a subtle bug.
- unsafe / build.rs / postinstall: no `unsafe`, no build script.
- Transitive additions: 2 (bitcoin_hashes, hex-conservative). `unicode-normalization` would be a
                      third if its feature were enabled; it is not, see the constraints below.
- Alternatives considered:
                      * **Hand-copying the 2048-word list.** Rejected outright. One wrong word makes
                        some vaults permanently unrecoverable, and nobody finds out until somebody
                        needs their key.
                      * **bip39 2.1.0.** Pins `unicode-normalization =0.1.22`, which conflicts with
                        the version the KDF path already pins. Downgrading a crypto-path dependency
                        to satisfy a wordlist would be the wrong trade.
                      * **Crockford Base32 instead of words.** Fewer dependencies, but markedly worse
                        to transcribe from paper, which is where a recovery key lives.
- Decision:           adopt
- Constraints:        pinned exactly (`=3.0.0`). `unicode-normalization` deliberately NOT enabled —
                      the English wordlist is pure ASCII, so it buys nothing, and enabling it would
                      pull a second copy of a crypto-path dependency into the tree.
                      `RecoveryKey::from_words` normalizes case and whitespace itself and calls
                      `parse_normalized`. Use is confined to `core/src/recovery.rs`.

### ed25519-dalek 2.1.1

- Reviewed by:        build team, 2026-09-25
- Role in the system: Ed25519 signing for account identity keys (Part III §1b). Sits on the
                      client/server trust boundary: the client signs a challenge, the server
                      verifies with a stored public key. From L6 the same primitive signs the
                      Merkle manifest, which is why it was adopted now rather than a JS shim.
- Maintenance:        dalek-cryptography, the reference Rust curve25519 lineage; actively
                      maintained, used by major Rust ecosystems (Solana, Substrate, ssh-key).
- Audit history:      curve25519-dalek 4.x was audited (Quarkslab, 2019 for 1.x; Zellic, 2022
                      for the 4.x rewrite). CVE-2022-21658 does not apply. The 2.x API removed
                      the legacy `Keypair::from_bytes` footgun and made verification strict by
                      default (`verify_strict` semantics, cofactorless), which is the behaviour
                      wanted here.
- unsafe / build.rs / postinstall: no `unsafe` in `ed25519-dalek` itself. `curve25519-dalek`
                      carries a `build.rs` that selects a backend, and `unsafe` in its simd
                      backend — not reached on wasm32 or on the default serial backend used here.
- Transitive additions: 7 (curve25519-dalek, ed25519, signature, spki, pkcs8, der, const-oid,
                      fiat-crypto via curve25519-dalek). `fiat-crypto` is formally verified
                      field arithmetic, which is a point in favour rather than against.
- Alternatives considered:
                      * **WebCrypto Ed25519 in the worker** — no new dependency, but the private
                        key cannot be derived from a seed and re-exported portably, and browser
                        support is recent enough to be a compatibility floor we do not control.
                      * **P-256 / ECDSA via WebCrypto** — same derivation problem, plus ECDSA
                        needs a nonce and a bad one leaks the key.
                      * **HMAC challenge-response** — no new dependency, but the server would
                        hold the verifier, so a stolen database would allow impersonation. That
                        is squarely inside L5's threat model and disqualifies it.
- Decision:           adopt
- Constraints:        pinned exactly (`=2.1.1`), `default-features = false` so no RNG is pulled
                      in — the key is derived, never randomly generated.
- Scope, revised 2026-09-29: the original constraint confined use to `identity.rs`. That no
                      longer holds and should not pretend to: from L6 the manifest signs with it,
                      and from L7 device keys, approvals, guarded-item requests and the vault
                      identity key do too (`device.rs`, `manifest.rs`, `guarded.rs`,
                      `sealbox.rs`, `recovery.rs`, `session.rs`, `wasm.rs`). Every signature
                      carries its own domain-separation label, so a signature made for one purpose
                      cannot be replayed as another. The independent review should look at that
                      label set as one piece.


### x25519-dalek 2.0.1

- Reviewed by:        build team, 2026-09-28
- Role in the system: X25519 key agreement for L7 — each device's and guardian's DH key, the
                      sealed relay boxes, and the per-guardian `Z` that guarded-item wrapping keys
                      are derived from. It sits under the guardian boundary: a flaw here is a flaw
                      in the one control meant to survive a compromised unlocked device.
- Maintenance:        dalek-cryptography, same lineage and maintainers as ed25519-dalek, already
                      adopted. Shares `curve25519-dalek` with it, so the field arithmetic under
                      both is one audited body of code.
- Audit history:      as for curve25519-dalek 4.x above. The 2.0 API made the dangerous
                      `StaticSecret` opt-in behind a feature flag.
- unsafe / build.rs / postinstall: none in `x25519-dalek`; curve25519-dalek as above.
- Transitive additions: none new — curve25519-dalek, rand_core and zeroize were already present.
- Alternatives considered:
                      * **WebCrypto X25519** — browser support is recent and uneven, and the keys
                        would live outside the core, where zeroization cannot be controlled.
                      * **Deriving DH keys from Ed25519 keys (birational map)** — one key pair per
                        device instead of two, but it couples signing and key agreement in a way
                        the independent review would rightly question. Two independent keys cost
                        32 bytes per roster entry.
- Decision:           adopt
- Constraints:        pinned exactly (`=2.0.1`), `default-features = false`, features
                      `static_secrets` (long-lived device keys need it), `zeroize`, `alloc`.
                      Every X25519 call goes through one function (`device::dh`) that refuses the
                      all-zero output of a low-order point. One raw DH output does leave the core:
                      a guardian’s per-request `Z` crosses the relay sealed to the requester’s
                      one-time session key, is used only as HKDF input (`WK = HKDF(GK ‖ Z)`),
                      and its bytes are zeroed in the worker straight after — though the decoded
                      response text it arrived in is a JS string and cannot be. The review should
                      look at it.


### qrcode-generator 2.0.4 (npm)

- Reviewed by:        build team, 2026-10-09
- Role:               draws the QR code an authenticator app scans when "Authenticator app" is set up.
                      It sees the otpauth:// link — which contains the TOTP secret — only to draw it.
- Maintenance:        kazuhikoarase/qrcode-generator, maintained since 2009, MIT.
- Dependencies:       none. No install scripts. Pure functions; no network, no DOM writes —
                      the app renders the modules itself as React SVG (`QrCode.tsx`), never via innerHTML.
- Alternatives:       drawing QR codes in the Rust core (adds a crate to the most-reviewed component for
                      a display feature); a remote QR service (would send the secret off the device — rejected).
- Decision:           adopt, pinned exactly.

### vitest 5.0.3 (npm, development only)

- Reviewed by:        build team, 2026-10-09
- Role:               runs the web client's unit tests (closes most of F-0024). Never shipped: it is a
                      devDependency and appears in no production bundle (the hygiene gate and SBOM check this).
- Decision:           adopt, pinned exactly; covered by the CI "build tools" audit at high and above.


---

*Generated 2026-09-19 from the frozen Phase 0 specification set.*
