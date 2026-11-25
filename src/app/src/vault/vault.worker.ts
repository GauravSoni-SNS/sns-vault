/// <reference lib="webworker" />
// The vault worker: WASM core + IndexedDB. Keys and decrypted records live here
// and nowhere else. The page talks to it only through the verbs in protocol.ts.
//
// The lock timers live here too, deliberately. A timer on the page would stop
// firing when the tab is throttled or backgrounded — precisely when the machine
// is unattended. The page only *reports* activity and visibility; the worker
// decides when to lock, and it is the worker that holds the keys.

import init, {
  AccountKey,
  BackupReader,
  BackupWriter,
  RecoverySession,
  StoredObjects,
  VaultHandle,
  accountKdfPolicy,
  contentHash,
  dataClass,
  generatePassword,
  ladderLevel,
  passwordEntropyBits,
  selfTest,
} from "../core-pkg/sns_vault_core.js";
import wasmUrl from "../core-pkg/sns_vault_core_bg.wasm?url";
import { endpoints } from "./api";
import {
  LOCK_POLICY_DEFAULT,
  MAX_INLINE_VIEW_BYTES,
  PRESENCE_DEFAULT,
  PRESENCE_REQUIRED,
  TWO_FACTOR_REQUIRED,
  type PresencePolicy,
  accountLabelError,
  foldLabel,
  type Api,
  type Event,
  type LockPolicy,
  type LockReason,
  type Method,
  type RecordView,
  type Request,
  type Response,
  type Summary,
  type UnlockInfo,
} from "./protocol";
import * as backoff from "./backoff";
import * as devices from "./devices";
import * as methods from "./presence-methods";
import { checkHealth } from "./health";
import { canFill, decideSave, lookalikeOf, siteOf, titleFor } from "./logins";
import * as integrity from "./integrity";
import * as sync from "./sync";
import * as sharedSync from "./shared-sync";
import * as store from "./storage";

declare const self: DedicatedWorkerGlobalScope;

let ready: Promise<void> | null = null;
let vault: VaultHandle | null = null;

let policy: LockPolicy = { ...LOCK_POLICY_DEFAULT };
/**
 * Tier A presence gate (Part IX §2). Held in the worker, where the reveal
 * happens, so the page cannot skip it by calling `reveal` directly. It stops a
 * person using an unattended, unlocked screen. It does not stop software already
 * running on this machine — for that, an item must be guarded — and the
 * interface says exactly that.
 */
let presence: PresencePolicy = { ...PRESENCE_DEFAULT };
let presenceUntil = 0;
/**
 * Approving a device and adding a guardian grant lasting trust, so they always
 * need the passphrase typed recently — whatever the reveal setting says. An
 * unlocked screen left unattended is enough to read what is on it, not to hand
 * someone a way back in. Five minutes covers comparing the six digits.
 */
const TRUST_WINDOW_MS = 5 * 60_000;
let trustUntil = 0;

function requireRecentPassphrase(): void {
  if (Date.now() > trustUntil) throw new Error(PRESENCE_REQUIRED);
}
/**
 * The vault was created in this session and has not been issued its first
 * recovery key yet. That one issue is the only key operation allowed without
 * typing the passphrase again — it was typed seconds ago, to create the vault.
 */
let freshlyCreated = false;
let lastSyncAt: number | null = null;
let lastSyncError: string | null = null;
let lastActivity = Date.now();
let hiddenSince: number | null = null;
let ticker: ReturnType<typeof setInterval> | null = null;
let warned = false;

const TICK_MS = 1_000;

function boot(): Promise<void> {
  ready ??= init({ module_or_path: wasmUrl }).then(() => selfTest());
  return ready;
}

/** Number of chunks stored for a document, counted from local storage. */
let chunkCounts = new Map<string, number>();
function chunkCountOf(fileId: string): number {
  return chunkCounts.get(fileId) ?? 0;
}

function requireVault(): VaultHandle {
  if (!vault) throw new Error("vault is locked");
  return vault;
}

/**
 * Who this worker talks to. On the website it is a dedicated worker owned by
 * one page. In the browser extension it is a SharedWorker: the vault tab, the
 * hidden background page that keeps it alive, and any page reopened after a
 * refresh all connect to the same open vault — which is why a refresh does not
 * lock it there. Replies go to the port that asked; events go to every port.
 */
interface Port {
  postMessage(message: unknown): void;
}
const sharedPorts = new Set<Port>();
const isShared = typeof (self as unknown as { onconnect?: unknown }).onconnect !== "undefined";

function emit(event: Event): void {
  if (isShared) for (const port of sharedPorts) port.postMessage(event);
  else self.postMessage(event);
}

/** Zeroize and drop the session. Safe to call when already locked. */
function lock(reason: LockReason | null): void {
  stopTicker();
  sharedSync.reset();
  const v = vault;
  vault = null;
  warned = false;
  hiddenSince = null;
  // lock() consumes the handle: it wipes records, then subkeys, then the vault
  // key, and frees the WASM object. Nothing can use the handle afterwards.
  v?.lock();
  presenceUntil = 0;
  trustUntil = 0;
  dropSecondStep();
  methods.reset();
  linkedThisSession = false;
  freshlyCreated = false;
  // A real lock (button, timer, hidden tab) ends the tab's ability to reopen
  // without the passphrase. The page going away ("shutdown") is a refresh or a
  // closed tab: the blob stays, and only the tab that holds its key can use it.
  if (reason !== "shutdown" && resumeSlot) {
    void integrity.forgetResume(resumeSlot);
    resumeSlot = null;
  }
  if (v && reason) emit({ event: "locked", reason });
}

function startTicker(): void {
  lastActivity = Date.now();
  warned = false;
  ticker ??= setInterval(checkTimers, TICK_MS);
  // Catch up with the other devices straight away: an approval, a revocation or
  // a new guardian decided elsewhere should not wait for someone to press Sync.
  // A few seconds' grace lets the unlock finish its own writes first.
  nextAutoSyncAt = Date.now() + 3_000;
}

/** How often an open vault syncs on its own, when it has an account. */
const AUTO_SYNC_MS = 60_000;
let nextAutoSyncAt = 0;
/** This tab's slot for reopening after a refresh (website only; vault/resume.ts). */
let resumeSlot: string | null = null;

async function autoSync(): Promise<void> {
  // Quietly skipped without an account, and never while an integrity fault is
  // latched — that waits for the person, not for a timer.
  if (!vault || integrityFault || !(await sync.isAuthenticated())) return;
  await ensureLinked();
  syncSoon();
  // Shared vaults ride along: what teammates changed shows up without a click.
  const v = vault;
  void sharedSync
    .refresh(v)
    .then((changed) => changed && emit({ event: "changed" }))
    .catch(() => undefined);
}

/**
 * Make sure the server holds this vault's header before syncing. A vault made
 * before its account existed has nothing on the server yet; without this, only
 * the "Sync now" button would ever create it, and nothing would sync by itself.
 */
let linkedThisSession = false;
async function ensureLinked(): Promise<void> {
  if (linkedThisSession || !vault) return;
  try {
    await sync.linkVault(vault.header(), 1, 1);
    linkedThisSession = true;
  } catch {
    /* the sync that follows reports why */
  }
}

// ------------------------------------------------- one vault, one online copy
//
// A vault on this device belongs to exactly one online copy (one account name).
// Without this, signing in under a new name gave the same vault a second, empty
// online copy — and the integrity check rightly saw the empty copy as the old
// one rolled back (V3), stopping sync with a tampering alarm (found 2026-10-13).
// The name is remembered on this device, sealed under the vault's guard key.

const ACCOUNT_NAME_SETTING = "account.name";

async function rememberedAccountName(): Promise<string | null> {
  if (!vault) return null;
  const sealed = await integrity.localSetting(ACCOUNT_NAME_SETTING);
  if (!sealed) return null;
  try {
    return new TextDecoder().decode(vault.openLocalSetting(ACCOUNT_NAME_SETTING, sealed));
  } catch {
    return null;
  }
}

async function rememberAccountName(label: string): Promise<void> {
  if (!vault) return;
  await integrity.setLocalSetting(ACCOUNT_NAME_SETTING, vault.sealLocalSetting(ACCOUNT_NAME_SETTING, new TextEncoder().encode(label)));
}

/** Refuse to give this vault a second online copy under another name. */
async function guardAccountName(label: string, purpose: "register" | "sign-in"): Promise<void> {
  if (!vault) return;
  const known = await rememberedAccountName();
  if (known !== null && known !== label) {
    throw new Error(
      `This vault's online copy is under the name "${known}". Sign in with that name — a vault can have only one online copy.`,
    );
  }
  // Older vaults did not remember the name. If one has already accepted an
  // online copy, a brand-new account would be a second copy: refuse it.
  if (known === null && purpose === "register" && (await integrity.getHead()) !== null) {
    throw new Error(
      "This vault already has an online copy under another name. Sign in with that name instead of making a new one.",
    );
  }
}

/** Just signed in or created the account: put the vault on the server now, not in a minute. */
async function startSyncingAfterSignIn(): Promise<void> {
  if (!vault) return;
  linkedThisSession = false;
  await ensureLinked();
  syncSoon();
}

function stopTicker(): void {
  if (ticker !== null) {
    clearInterval(ticker);
    ticker = null;
  }
}

function checkTimers(): void {
  if (!vault) {
    stopTicker();
    return;
  }
  const now = Date.now();

  if (policy.hiddenMs > 0 && hiddenSince !== null && now - hiddenSince >= policy.hiddenMs) {
    lock("hidden");
    return;
  }

  if (policy.idleMs > 0) {
    const idleFor = now - lastActivity;
    if (idleFor >= policy.idleMs) {
      lock("idle");
      return;
    }
    const remaining = policy.idleMs - idleFor;
    if (remaining <= policy.warnMs) {
      // Re-emitted each tick so the page can render a live countdown.
      emit({ event: "lockWarning", msRemaining: remaining });
      warned = true;
    } else if (warned) {
      // Activity pushed the deadline back out; cancel the warning.
      warned = false;
      emit({ event: "lockWarning", msRemaining: 0 });
    }
  }

  if (now >= nextAutoSyncAt && syncInFlight === null) {
    nextAutoSyncAt = now + AUTO_SYNC_MS;
    void autoSync().catch(() => undefined);
  }
}

/** Decrypt every stored envelope into the session. Failures are reported, not hidden. */
async function loadAll(v: VaultHandle): Promise<UnlockInfo> {
  const failed: string[] = [];
  for (const [id, envelope] of await store.allRecords()) {
    try {
      v.load(id, envelope);
    } catch {
      failed.push(id);
    }
  }
  const filesFailed: string[] = [];
  for (const [id, header] of await store.allFiles()) {
    try {
      // Revision 1 until document versioning lands; the header's own claim is
      // checked against it, so a rewritten header still fails.
      v.loadFile(id, header, 1);
    } catch {
      filesFailed.push(id);
    }
  }
  return {
    count: v.count(),
    fileCount: v.fileCount(),
    kdfMemoryMib: v.kdfMemoryMib(),
    failed,
    filesFailed,
    keyPagesLocked: v.keyPagesLocked(),
  };
}

type Handler<M extends Method> = (params: Api[M][0]) => Promise<Api[M][1]> | Api[M][1];

/**
 * Set when a manifest check fails. Once set, the vault is read-only until the
 * user clears it: an integrity failure means the server is lying about what the
 * vault contains, and carrying on syncing against it would be applying the lie.
 */
let integrityFault: { check: string; message: string; at: number } | null = null;

function refuseIfCompromised(): void {
  if (integrityFault) {
    throw new Error(
      `sync is halted: vault integrity check ${integrityFault.check} failed. ` +
        "Nothing has been changed locally. Clear the warning to try again.",
    );
  }
}

/**
 * The core operations sync needs for the manifest.
 *
 * Every one of them is a method on the unlocked session, so the signing key
 * never leaves the core and there is no path by which the page could ask for a
 * manifest to be signed over a leaf set it chose.
 */
/**
 * Everything this vault holds right now, as manifest leaves.
 *
 * The revision comes from the core and the content hash from the stored
 * ciphertext, so a leaf is a statement about bytes on this device rather than
 * about anything the server said. An object whose envelope is missing locally is
 * left out — a leaf we cannot compute is one we must not sign.
 */
async function localLeaves(v: VaultHandle): Promise<sync.LeafRecordOut[]> {
  const out: sync.LeafRecordOut[] = [];

  for (const r of v.search("") as Array<{ id: string }>) {
    const envelope = await store.getRecord(r.id);
    if (!envelope) continue;
    const view = v.view(r.id) as { revision: number };
    out.push({
      kind: sync.KIND_RECORD,
      id: store.canonicalObjectId(r.id),
      revision: Number(view.revision),
      isTombstone: false,
      contentHash: contentHash(envelope),
    });
  }

  for (const f of v.searchFiles("") as Array<{ id: string; revision: number }>) {
    const header = await store.getFileHeader(f.id);
    if (!header) continue;
    out.push({
      kind: sync.KIND_FILE,
      id: store.canonicalObjectId(f.id),
      revision: Number(f.revision),
      isTombstone: false,
      contentHash: contentHash(header),
    });
  }
  return out;
}

async function integrityOps(v: VaultHandle): Promise<sync.IntegrityOps> {
  const id = await devices.integrityIdentity(v);
  return {
    contentHash: (bytes) => contentHash(bytes),
    me: id.me,
    vaultId: v.vaultId(),
    verifyManifest: (envelope, ourDevice, ourLegacy, lastCounter, lastHash, lastEnvelope, leaves, liveBefore) =>
      v.verifyManifest(envelope, ourDevice, ourLegacy, lastCounter, lastHash, lastEnvelope, leaves, liveBefore) as ReturnType<
        sync.IntegrityOps["verifyManifest"]
      >,
    publishManifest: (authorDevice, counter, prevHash, createdAt, leaves, roster) =>
      v.publishManifest(authorDevice, counter, prevHash, createdAt, leaves, roster),
    signAttestation: id.signAttestation,
    selfApproval: id.selfApproval,
    checkFork: (ours, echoed, others) => v.checkFork(ours, echoed, others),
    openName: (nameEnc) => {
      try {
        return v.openDeviceName(nameEnc);
      } catch {
        return null;
      }
    },
  };
}

/** Persist a header the core changed (the L7 migration, for one). */
async function persistHeaderIfChanged(v: VaultHandle): Promise<void> {
  if (!v.takeHeaderDirty()) return;
  await store.putHeader(v.header());
  await pushHeader(v);
}

/** Store and queue a record the core just re-encrypted. */
async function storeSaved(saved: { id: string; envelope: Uint8Array; free(): void }): Promise<void> {
  await store.putRecord(saved.id, saved.envelope);
  await sync.markDirty("record", saved.id);
  saved.free();
}

/**
 * Sync in the background after something that must reach the server promptly —
 * an approval, a revocation, a ratchet. Not awaited by the caller: the local
 * change is committed already, and a failure here is picked up by the next sync.
 */
function syncSoon(): void {
  if (!vault) return;
  void Promise.resolve(handlers.syncNow(undefined as never)).catch(() => undefined);
}

/** Rotate the vault key, re-wrapping under `passphrase` (already checked by the caller). */
async function rotateUnder(v: VaultHandle, passphrase: Uint8Array): Promise<{ words: string; keyGeneration: number; records: number }> {
  const stored = await collectStored(false);
  let result;
  try {
    result = v.rotate(passphrase, "desktop", Date.now(), stored);
  } finally {
    stored.free();
  }
  try {
    const records = await persistRotation(result);
    await pushHeader(v);
    const words = result.takeRecoveryWords() ?? "";
    return { words, keyGeneration: result.keyGeneration(), records };
  } finally {
    result.free();
  }
}

let syncInFlight: Promise<sync.SyncResult> | null = null;
let syncAgain = false;

const ROTATED_ELSEWHERE =
  "Your vault key was changed on another device. Lock this vault and unlock it again to switch to the new key. " +
  "Until then this device does not sync, so nothing it holds can overwrite the new copies.";

async function runSync(v: VaultHandle): Promise<sync.SyncResult> {
  try {
    // A device still holding the retired key must not push: its copies would be
    // accepted as newer and be unreadable everywhere else. Checked every time,
    // because the rotation can happen on another device while this one is open.
    // The generation only: the header itself is fetched just when it is needed.
    const remoteGen = await sync.remoteGeneration().catch(() => null);
    if (remoteGen !== null && remoteGen > v.keyGeneration()) throw new Error(ROTATED_ELSEWHERE);

    // Who was on the device list before this sync, to notice a device that
    // joins (it adds itself on first contact) and say so (devices.ts).
    const rosterBefore = (await integrity.getHead())?.devices ?? null;

    const result = await sync.syncOnce({
      integrity: await integrityOps(v),
      localLeaves: () => localLeaves(v),
      // Admission goes through the core: a pulled envelope is decrypted with
      // AAD built from the id we asked for, so a substituted or rolled-back
      // object fails here instead of being written to local storage.
      admitRecord: (id, envelope) => {
        try {
          v.load(id, envelope);
          return true;
        } catch {
          return false;
        }
      },
      // Conflicts are settled in sync.syncOnce before either admit is called:
      // a remote copy never replaces a newer local one, and when both sides
      // changed the same object from the same revision the server's copy is
      // kept and the fact is reported (SyncResult.conflicts).
      keepConflictCopy: async (id) => {
        const view = v.view(id) as RecordView;
        if (view.guarded) return; // its password opens only through a guardian; the other device's copy stands
        const password = view.hasPassword ? (v.reveal(id) as string) : "";
        const when = new Date().toLocaleString();
        await handlers.save({
          id: undefined,
          input: {
            title: `${view.title || "Login"} (conflict copy, ${when})`,
            username: view.username,
            password,
            url: view.url,
            notes: view.notes,
            tags: view.tags,
          },
        });
      },
      admitFile: (id, header, revision) => {
        try {
          v.loadFile(id, header, revision);
          return true;
        } catch {
          return false;
        }
      },
      forgetRecord: (id) => {
        try {
          v.remove(id);
        } catch {
          /* already gone locally */
        }
      },
      forgetFile: (id) => {
        try {
          v.removeFile(id);
        } catch {
          /* already gone locally */
        }
      },
      keyGeneration: () => v.keyGeneration(),
      recordRevision: (id) => {
        try {
          return (v.view(id) as { revision: number }).revision;
        } catch {
          return null;
        }
      },
      fileMeta: (id) => {
        const found = (v.searchFiles("") as Array<{ id: string; revision: number }>).find((f) => f.id === id);
        if (!found) return null;
        // chunkCount is recoverable from the stored header via the core, but the
        // listing does not carry it; derive it from the stored chunk keys instead.
        return { revision: found.revision, chunkCount: chunkCountOf(id) };
      },
    });
    devices.noteNewDevices(rosterBefore, (await integrity.getHead())?.devices ?? null, (await devices.myDevice()).handle.signPublic());
    // Something arrived from another device: tell every open page to read its
    // lists again (they were showing what was there before — found 2026-10-13).
    if (result.pulled.records + result.pulled.files > 0) emit({ event: "changed" });
    lastSyncAt = Date.now();
    lastSyncError =
      result.rejected.length > 0
        ? `${result.rejected.length} object(s) failed to decrypt`
        : result.conflicts.length > 0
          ? `${result.conflicts.length} item(s) were changed on another device at the same time; both versions are kept (yours is marked "conflict copy")`
          : null;
    return result;
  } catch (e) {
    lastSyncError = e instanceof Error ? e.message : String(e);
    // An integrity failure is not a transient error and must never be shown as
    // one. It latches: no further sync runs until the user has seen it and
    // said so (Part IV §3).
    if (e instanceof sync.IntegrityError) {
      integrityFault = { check: e.check, message: e.message, at: Date.now() };
    }
    throw e;
  }
}

const b64 = {
  encode: (bytes: Uint8Array) => {
    let s = "";
    for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    return btoa(s);
  },
  decode: (text: string) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0)),
};

/**
 * Register or sign in with an account identity key (Part III §1b).
 *
 * The passphrase arrives transferred from the page and is zeroized by the core
 * before `derive` returns, on the success path and the failure path alike. The
 * signing key never leaves this function: it is used once and freed.
 */
/**
 * A sign-in waiting for its second step. For "sign in and open" it also holds
 * the copy of the passphrase that will open the vault once the code is right —
 * zeroed the moment it is used, abandoned, or replaced.
 */
let pendingSecondStep: { ticket: string; at: number; forVault: Uint8Array | null; label: string } | null = null;
const SECOND_STEP_TTL_MS = 5 * 60_000;

function dropSecondStep(): void {
  pendingSecondStep?.forVault?.fill(0);
  pendingSecondStep = null;
}

async function accountCeremony(
  purpose: "key_register" | "key_login",
  rawLabel: string,
  passphrase: Uint8Array,
): Promise<{ label: string }> {
  const label = foldLabel(rawLabel);
  const complaint = accountLabelError(label);
  if (complaint) {
    passphrase.fill(0);
    throw new Error(complaint);
  }

  let options;
  try {
    options = await endpoints.keyOptions(label, purpose);
  } catch (e) {
    // The passphrase is still ours until the core takes it.
    passphrase.fill(0);
    throw e;
  }

  // The server proposes the Argon2id parameters, and the client has to derive
  // under them or it cannot reproduce its own key. That makes this the server's
  // decision about how expensive guessing this passphrase will be — so for a NEW
  // account the client refuses anything below its own policy. A hostile server
  // offering the bare floor would otherwise weaken every account it created, and
  // nothing on screen would look different.
  //
  // At sign-in the parameters must match what the account was made with, so they
  // are accepted as given; the core still refuses anything below the floor, and
  // an account created under weak parameters is a rotation problem rather than a
  // reason to lock its owner out.
  if (purpose === "key_register") {
    const policy = accountKdfPolicy() as { memKib: number; iterations: number; parallelism: number };
    const weak =
      options.kdf.memKib < policy.memKib ||
      options.kdf.iterations < policy.iterations ||
      options.kdf.parallelism < policy.parallelism;
    if (weak) {
      passphrase.fill(0);
      throw new Error(
        "the server asked for weaker key-derivation settings than this build allows " +
          `(${options.kdf.memKib} KiB / ${options.kdf.iterations} passes, ` +
          `expected at least ${policy.memKib} KiB / ${policy.iterations}). No account was created.`,
      );
    }
  }

  const key = AccountKey.derive(
    passphrase,
    b64.decode(options.salt),
    options.kdf.memKib,
    options.kdf.iterations,
    options.kdf.parallelism,
  );
  try {
    const signature = key.sign(
      purpose === "key_register" ? "register" : "login",
      label,
      b64.decode(options.challenge),
    );
    if (purpose === "key_register") {
      await endpoints.keyRegister(options.challengeId, label, b64.encode(key.publicKey()), b64.encode(signature));
    } else {
      const out = await endpoints.keyVerify(options.challengeId, label, b64.encode(signature));
      if (out.twoFactorRequired && out.ticket) {
        // Passphrase step passed; no session yet. Keep the ticket (worker
        // memory only, 5 minutes) for the code the person types next.
        pendingSecondStep = { ticket: out.ticket, at: Date.now(), forVault: null, label };
        throw new Error(TWO_FACTOR_REQUIRED);
      }
    }
  } finally {
    key.free();
  }
  return { label };
}

/**
 * Collect every object this vault holds, for a rotation or a recovery.
 *
 * The core refuses to rotate without the documents, because a rotation
 * re-encrypts what it is given and anything missing would stay sealed under a
 * key that is about to be destroyed.
 */
/**
 * The header a recovery runs against.
 *
 * Local first, then the server's copy — someone recovering a vault has usually
 * lost the device too, and telling them there is nothing to recover because
 * this browser is empty would be exactly wrong.
 */
async function recoveryHeader(): Promise<Uint8Array> {
  const local = await store.getHeader();
  if (local) return local;
  const remote = await sync.remoteHeader();
  if (!remote) throw new Error("no vault found in this browser or on the server");
  return remote.header;
}

/**
 * Push a changed header to the server, if there is a session.
 *
 * Failing here is not fatal and must not be: the change is already committed
 * locally, and the next sync carries it. Treating it as fatal would mean a
 * network blip could leave the local and remote headers permanently disagreeing
 * with nobody having been told.
 */
async function pushHeader(v: VaultHandle): Promise<void> {
  try {
    await sync.replaceRemoteHeader(v.header(), v.keyGeneration());
  } catch {
    /* carried by the next sync */
  }
}

function isLoaded(v: VaultHandle, id: string): boolean {
  try {
    v.view(id);
    return true;
  } catch {
    return false;
  }
}

function isFileLoaded(v: VaultHandle, id: string): boolean {
  return (v.searchFiles("") as Array<{ id: string }>).some((f) => f.id === id);
}

/** A record's current revision, from the core. Defaults to 1 if it is unknown. */
function recordRevisionOf(v: VaultHandle, id: string): number {
  try {
    return Number((v.view(id) as { revision: number }).revision);
  } catch {
    return 1;
  }
}

async function collectStored(includeRecords: boolean): Promise<StoredObjects> {
  const stored = new StoredObjects();
  if (includeRecords) {
    for (const [id, envelope] of await store.allRecords()) {
      stored.addRecord(store.canonicalObjectId(id), envelope);
    }
  }
  for (const [id, header] of await store.allFiles()) {
    stored.addFile(store.canonicalObjectId(id), header);
  }
  return stored;
}

/**
 * Persist a rotation, objects first and the header last.
 *
 * The order is the whole safety property. A header naming a generation whose
 * records were never written is a vault that will not open; records written
 * under a header that was never updated is a rotation that can simply be run
 * again.
 */
async function persistRotation(result: {
  recordCount: () => number;
  recordId: (i: number) => string;
  recordEnvelope: (i: number) => Uint8Array;
  fileCount: () => number;
  fileId: (i: number) => string;
  fileHeader: (i: number) => Uint8Array;
  header: () => Uint8Array;
}): Promise<number> {
  const records = result.recordCount();
  for (let i = 0; i < records; i++) {
    const id = result.recordId(i);
    await store.putRecord(id, result.recordEnvelope(i));
    // Every object changed, so every object has to go to the server again.
    await sync.markDirty("record", id);
  }
  for (let i = 0; i < result.fileCount(); i++) {
    const id = result.fileId(i);
    await store.putFileHeader(id, result.fileHeader(i));
    await sync.markDirty("file", id);
  }
  await store.putHeader(result.header());
  return records;
}

const handlers: { [M in Method]: Handler<M> } = {
  async status() {
    // Storage is for persistence, not for running. If it is unavailable the app
    // must still start — degraded and saying so — rather than showing a dead
    // screen, because the cryptographic core needs no storage at all.
    // Storage never decides whether the vault opens. If IndexedDB is unusable,
    // the store falls back to memory and reports it — the vault works either way.
    const be = await store.backendStatus();
    const localHeader = await store.getHeader();
    // When there is nothing stored locally, the server may still hold the header.
    // That is the path back in for a browser that cannot store anything.
    let remoteAvailable = false;
    if (!localHeader) {
      try {
        // Existence only. The locked screen asks for status every second; fetching
        // the whole header here used up its download limit in seconds (2026-10-13).
        remoteAvailable = (await sync.remoteGeneration()) !== null;
      } catch {
        remoteAvailable = false;
      }
    }
    return {
      exists: localHeader !== undefined,
      remoteAvailable,
      unlocked: vault !== null,
      ladderLevel: ladderLevel(),
      dataClass: dataClass(),
      failures: await backoff.currentFailures(),
      lockoutMsRemaining: await backoff.remainingMs(),
      persistent: be.kind === "indexeddb",
      storageReason: be.reason,
      // A guardian holds no vault. If this browser has a guardian identity and
      // no vault header, it is a guardian and nothing else.
      guardianMode: localHeader === undefined && (await devices.isGuardian()),
    };
  },

  async storageStatus() {
    const be = await store.backendStatus();
    return { persistent: be.kind === "indexeddb", reason: be.reason };
  },

  /** Try IndexedDB again, after the user has fixed whatever was blocking it. */
  async storageRetry() {
    const be = await store.retryPersistent();
    return { persistent: be.kind === "indexeddb", reason: be.reason };
  },

  async storageRepair() {
    lock(null);
    await store.forceDelete();
    backoff.reset();
    const be = await store.retryPersistent();
    return { persistent: be.kind === "indexeddb", reason: be.reason };
  },

  async create({ passphrase, profile }) {
    if (await store.getHeader()) {
      passphrase.fill(0);
      throw new Error("a vault already exists in this browser");
    }
    lock(null);
    // create() zeroizes `passphrase` in place before returning.
    const v = VaultHandle.create(passphrase, profile, Date.now());
    v.takeHeaderDirty(); // a new vault's header is written just below
    await store.putHeader(v.header());
    vault = v;
    freshlyCreated = true;
    startTicker();
    return {
      count: 0,
      fileCount: 0,
      kdfMemoryMib: v.kdfMemoryMib(),
      failed: [],
      filesFailed: [],
      keyPagesLocked: v.keyPagesLocked(),
    };
  },

  /**
   * The new-flow sign-up (2026-10-13): one email, one main password, and the
   * vault is online from the start. The account is registered FIRST, so an
   * email that is already taken, or a server that cannot be reached, leaves
   * nothing half-made on this device; only then is the vault created here.
   * The passphrase is used twice (account key, vault key), so it is copied once
   * inside the worker and both copies are zeroized by the core.
   */
  async signUp({ email, passphrase, profile }) {
    if (await store.getHeader()) {
      passphrase.fill(0);
      throw new Error("a vault already exists in this browser");
    }
    const forVault = passphrase.slice();
    let label: string;
    try {
      ({ label } = await accountCeremony("key_register", email, passphrase));
    } catch (e) {
      forVault.fill(0);
      throw e;
    }
    const info = await handlers.create({ passphrase: forVault, profile });
    await rememberAccountName(label);
    await startSyncingAfterSignIn();
    return info;
  },

  async unlock({ passphrase }) {
    // Prefer the local copy; fall back to the server's when there is none.
    let header = await store.getHeader();
    let fromServer = false;
    if (!header) {
      // "The server says there is no vault" and "the server could not be asked"
      // are different facts, and telling someone their vault does not exist when
      // the truth is a rate limit or a dropped connection is the worst possible
      // way to be wrong.
      let remote;
      try {
        remote = await sync.remoteHeaderOrSignedOut();
      } catch (e) {
        passphrase.fill(0);
        const why = e instanceof Error ? e.message : String(e);
        throw new Error(
          `nothing is stored in this browser and the server could not be reached to fetch your vault (${why}). ` +
            "Your vault has not been lost — try again shortly.",
        );
      }
      if (remote === "signed-out") {
        passphrase.fill(0);
        throw new Error("You're signed out of your online copy. Sign in again with your email and main password.");
      }
      if (remote) {
        header = remote.header;
        fromServer = true;
      }
    }
    if (!header) {
      passphrase.fill(0);
      throw new Error("no vault in this browser, and this account has none on the server");
    }

    // Throttle check happens BEFORE key derivation. A locked-out attempt must
    // cost the attacker the wait, not give them a free Argon2id oracle.
    const waitMs = await backoff.remainingMs();
    if (waitMs > 0) {
      passphrase.fill(0);
      throw new Error(`too many failed attempts — wait ${Math.ceil(waitMs / 1000)}s`);
    }

    lock(null);
    // Kept for one more attempt against the server's header, if it is newer.
    const spare = passphrase.slice();
    let v: VaultHandle;
    try {
      v = VaultHandle.unlock(passphrase, header); // zeroizes `passphrase`
    } catch (e) {
      spare.fill(0);
      const { failures, penaltyMs } = await backoff.recordFailure();
      const suffix =
        penaltyMs > 0 ? ` — ${failures} failed attempts, wait ${Math.ceil(penaltyMs / 1000)}s` : "";
      throw new Error(`${e instanceof Error ? e.message : String(e)}${suffix}`);
    }
    await backoff.recordSuccess();

    // The vault key may have been rotated on another device since this one was
    // last open. Its header is on the server; the same passphrase opens it
    // unless the rotation was a recovery that set a new one. Only a strictly
    // newer generation of this same vault is ever adopted.
    let adopted = false;
    if (!fromServer) {
      // Ask for the generation first; download the header only if it is newer.
      const remoteGen = await sync.remoteGeneration().catch(() => null);
      const remote = remoteGen !== null && remoteGen > v.keyGeneration() ? await sync.remoteHeader().catch(() => null) : null;
      if (remote && remote.keyGeneration > v.keyGeneration()) {
        try {
          const next = VaultHandle.unlock(spare, remote.header);
          if (next.vaultId() === v.vaultId() && next.keyGeneration() > v.keyGeneration()) {
            v.lock();
            v = next;
            adopted = true;
            await store.putHeader(remote.header);
          } else {
            next.lock();
          }
        } catch {
          // Opened with a different passphrase elsewhere. This device keeps
          // its old key and refuses to sync (runSync) until it is unlocked
          // with the new passphrase; Sync says why.
          lastSyncError = ROTATED_ELSEWHERE;
        }
      }
    }
    spare.fill(0);

    vault = v;
    // Opened from the extension's login card: a vault tab showing "locked" opens too.
    emit({ event: "unlocked" });
    // The main password was typed just now: that is "confirm it's you" already.
    // Without this, filling a login right after unlocking asked for it again.
    presenceUntil = Date.now() + presence.graceMs;
    startTicker();

    if (adopted) {
      // Every copy held here was sealed under the retired key. Take the
      // server's, from the beginning; what this device changed and never sent
      // was written under a key that no longer exists and cannot be kept.
      await persistHeaderIfChanged(v);
      const before = await loadAll(v);
      const stale = new Set([...before.failed, ...before.filesFailed]);
      const lostEdits = ((await store.getSyncList("dirty_records")) ?? []).filter((id) => stale.has(id)).length;
      await sync.clearDirtyFor(stale);
      await sync.resetCursor();
      try {
        await Promise.resolve(handlers.syncNow(undefined as never));
      } catch {
        /* reported by Sync; the vault is open */
      }
      if (lostEdits > 0) {
        lastSyncError =
          `Your vault key was changed on another device. ${lostEdits} change${lostEdits === 1 ? "" : "s"} made on this ` +
          "device before that, and never synced, could not be kept.";
      }
      const stillFailed = before.failed.filter((id) => !isLoaded(v, id));
      const filesStillFailed = before.filesFailed.filter((id) => !isFileLoaded(v, id));
      return { ...before, count: v.count(), fileCount: v.fileCount(), failed: stillFailed, filesFailed: filesStillFailed };
    }

    if (fromServer) {
      // Nothing is stored locally, so everything has to come down from the
      // server before the vault is usable.
      try {
        await store.putHeader(header);
      } catch {
        // Storage is unavailable; the memory backend keeps it for this session.
      }
      try {
        await Promise.resolve(handlers.syncNow(undefined as never));
      } catch {
        // A failed first pull is not fatal — the vault is open, and Sync can retry.
      }
    }
    // A vault from before L7 gains its identity key and guard key on this
    // unlock. The header changed; persist it before anything else happens.
    await persistHeaderIfChanged(v);
    return loadAll(v);
  },

  lock({ reason }) {
    lock(reason ?? "manual");
  },

  /**
   * Website only: let this tab reopen the vault after a refresh (owner decision
   * 2026-10-13). The vault key is sealed under the tab's key (core:
   * seal_resume) and kept beside the vault; the tab key itself stays in the
   * tab's sessionStorage, so closing the tab ends it.
   */
  async armResume({ tabKey, slot }) {
    const v = requireVault();
    try {
      await integrity.setResume(slot, Array.from(v.sealResume(tabKey)));
      resumeSlot = slot;
    } finally {
      tabKey.fill(0);
    }
  },

  /** Reopen after a refresh with this tab's key. Null when there is nothing to reopen. */
  async resumeTab({ tabKey, slot }) {
    if (vault) {
      tabKey.fill(0);
      return handlers.resume(undefined as never);
    }
    const blob = await integrity.getResume(slot);
    const header = await store.getHeader();
    if (!blob || !header) {
      tabKey.fill(0);
      return null;
    }
    let v: VaultHandle;
    try {
      v = VaultHandle.resume(tabKey, Uint8Array.from(blob), header); // zeroizes tabKey
    } catch {
      // A rotated vault, a damaged blob: not reopenable. Ask for the passphrase.
      await integrity.forgetResume(slot);
      return null;
    }
    // Used once: the page arms a fresh slot straight after (App.tsx).
    await integrity.forgetResume(slot);
    vault = v;
    startTicker();
    await persistHeaderIfChanged(v);
    return loadAll(v);
  },

  touch() {
    lastActivity = Date.now();
  },

  visibility({ hidden }) {
    hiddenSince = hidden ? Date.now() : null;
    if (!hidden) lastActivity = Date.now();
  },

  setLockPolicy({ policy: p }) {
    policy = {
      idleMs: Math.max(0, p.idleMs),
      hiddenMs: Math.max(0, p.hiddenMs),
      warnMs: Math.max(0, Math.min(p.warnMs, p.idleMs)),
    };
    lastActivity = Date.now();
  },

  search({ query }) {
    return requireVault().search(query);
  },

  view({ id }) {
    const v = requireVault();
    const view = v.view(id) as RecordView;
    if (!view.guarded) return view;
    const info = v.guardedInfo(id) as { dual: boolean } | null;
    return { ...view, dual: info?.dual ?? false };
  },

  // ---------------------------------------------------------------- shared vaults

  async sharedRefresh() {
    const v = requireVault();
    await sharedSync.refresh(v);
    return sharedSync.list(v);
  },

  async sharedCreate({ orgId, name }) {
    return { id: await sharedSync.create(requireVault(), orgId, name) };
  },

  sharedItems({ sharedId, query }) {
    return requireVault().sharedSearch(sharedId, query) as Summary[];
  },

  sharedView({ sharedId, id }) {
    return requireVault().sharedView(sharedId, id) as RecordView;
  },

  sharedReveal({ sharedId, id }) {
    const v = requireVault();
    if (presence.enabled && Date.now() > presenceUntil) throw new Error(PRESENCE_REQUIRED);
    return v.sharedReveal(sharedId, id);
  },

  async sharedSave({ sharedId, id, input }) {
    const out = await sharedSync.save(requireVault(), sharedId, id, input);
    emit({ event: "changed" });
    return out;
  },

  async sharedRemove({ sharedId, id }) {
    await sharedSync.remove(requireVault(), sharedId, id);
    emit({ event: "changed" });
  },

  async sharedPeople({ sharedId }) {
    requireVault();
    return sharedSync.people(sharedId);
  },

  async sharedGrant({ sharedId, userId, canManage }) {
    await sharedSync.grant(requireVault(), sharedId, userId, canManage);
  },

  async sharedRevoke({ sharedId, userId }) {
    await sharedSync.revoke(requireVault(), sharedId, userId);
  },

  async sharedRotate({ sharedId }) {
    await sharedSync.rotate(requireVault(), sharedId);
  },

  async sharedDelete({ sharedId }) {
    requireVault();
    await sharedSync.destroy(sharedId);
    await sharedSync.refresh(requireVault());
  },

  sharingFingerprint() {
    return VaultHandle.sharingFingerprint(requireVault().sharingPublicKey());
  },

  async accountLabel() {
    return rememberedAccountName();
  },

  reveal({ id }) {
    const v = requireVault();
    if (presence.enabled && Date.now() > presenceUntil) throw new Error(PRESENCE_REQUIRED);
    const shared = sharedSync.parseRef(id);
    return shared ? v.sharedReveal(shared.sharedId, shared.itemId) : v.reveal(id);
  },

  searchAll({ query }) {
    const v = requireVault();
    const shared = sharedSync.allSummaries(v, query).map((s) => ({ ...s, title: `${s.title} · ${s.sharedName}` }));
    return [...(v.search(query) as Summary[]), ...shared];
  },

  async save({ id, input }) {
    const r = requireVault().save(id, input, Date.now());
    const out = { id: r.id, revision: r.revision };
    await store.putRecord(r.id, r.envelope);
    r.free();
    await sync.markDirty("record", out.id);
    return out;
  },

  /**
   * "Save this login?" — what to ask after someone signs in on a website
   * (SAVE_AND_FILL_PLAN.md §4.3). Saved passwords for that site are compared
   * here, inside the worker; only the decision goes back. Guarded items are
   * left out: their passwords open only with a guardian.
   */
  loginDecide({ url, username, password }) {
    const v = requireVault();
    const site = siteOf(url)?.site;
    const saved = site
      ? (v.search("") as Summary[])
          .filter((s) => !s.guarded && siteOf(s.url)?.site === site)
          .map((s) => ({ id: s.id, url: s.url, username: s.username, password: v.reveal(s.id) as string }))
          .concat(
            sharedSync
              .allSummaries(v)
              .filter((s) => siteOf(s.url)?.site === site)
              .map((s) => {
                const r = sharedSync.parseRef(s.id)!;
                return { id: s.id, url: s.url, username: s.username, password: v.sharedReveal(r.sharedId, r.itemId) };
              }),
          )
      : [];
    return decideSave({ url, username, password }, saved, new Set());
  },

  /**
   * Saved logins that may be filled on this page (exact site; https never
   * offered on http), and whether the page imitates one of the saved sites.
   * No passwords: those come one at a time from loginFill.
   */
  loginMatches({ url }) {
    const v = requireVault();
    const shared = sharedSync.allSummaries(v);
    const all = [...(v.search("") as Summary[]), ...shared];
    const names = new Map(shared.map((s) => [s.id, s.sharedName]));
    const matches = all
      .filter((s) => canFill(s.url, url))
      .map((s) => ({
        id: s.id,
        title: names.has(s.id) ? `${s.title} · ${names.get(s.id)}` : s.title,
        username: s.username,
        guarded: s.guarded,
      }));
    const lookalike = matches.length === 0 ? lookalikeOf(url, all.map((s) => s.url)) : null;
    return { matches, lookalike };
  },

  /**
   * One login's username and password, to fill into a page. The site is
   * checked again here — the caller's word is not enough — and the same
   * "confirm it's you" rule as Show applies.
   */
  loginFill({ id, url }) {
    const v = requireVault();
    const shared = sharedSync.parseRef(id);
    if (shared) {
      const sv = v.sharedView(shared.sharedId, shared.itemId) as RecordView;
      if (!canFill(sv.url, url)) throw new Error("That login belongs to a different site.");
      if (presence.enabled && Date.now() > presenceUntil) throw new Error(PRESENCE_REQUIRED);
      return { username: sv.username, password: v.sharedReveal(shared.sharedId, shared.itemId) };
    }
    const view = v.view(id) as RecordView;
    if (!canFill(view.url, url)) throw new Error("That login belongs to a different site.");
    if (view.guarded) throw new Error("This login is protected by your second device. Open it in the vault.");
    if (presence.enabled && Date.now() > presenceUntil) throw new Error(PRESENCE_REQUIRED);
    return { username: view.username, password: v.reveal(id) as string };
  },

  /** Save a login caught on a website: a new item, or a new password on an existing one. */
  async loginSave({ url, username, password, updateId }) {
    const v = requireVault();
    let saved;
    const sharedTarget = updateId ? sharedSync.parseRef(updateId) : null;
    if (sharedTarget) {
      const sv = v.sharedView(sharedTarget.sharedId, sharedTarget.itemId) as RecordView;
      const out = await sharedSync.save(v, sharedTarget.sharedId, sharedTarget.itemId, {
        title: sv.title,
        username: sv.username,
        password,
        url: sv.url,
        notes: sv.notes,
        tags: sv.tags,
      });
      emit({ event: "changed" });
      return { id: updateId!, revision: out.revision };
    }
    if (updateId) {
      const view = v.view(updateId) as RecordView;
      if (view.guarded) throw new Error("This login is protected by your second device. Change it in the vault.");
      saved = await handlers.save({
        id: updateId,
        input: { title: view.title, username: view.username, password, url: view.url, notes: view.notes, tags: view.tags },
      });
    } else {
      const site = siteOf(url);
      if (!site) throw new Error("That isn't a website address.");
      saved = await handlers.save({
        id: undefined,
        input: { title: titleFor(site), username, password, url: `${site.scheme}//${site.host}`, notes: "", tags: [] },
      });
    }
    // Saved from a website (the extension's card or prompt): an open vault tab shows it now, not at the next sync.
    emit({ event: "changed" });
    return saved;
  },

  async remove({ id }) {
    const v = requireVault();
    let revision: number | null = null;
    try {
      revision = (v.view(id) as { revision: number }).revision;
    } catch {
      /* not readable: removed without a tombstone, as before */
    }
    v.remove(id);
    await store.deleteRecord(id);
    // Tell the online copy (and every other device) at the next sync.
    if (revision !== null) await sync.markDeleted("record", id, revision + 1);
  },

  generate({ options }) {
    return { password: generatePassword(options), bits: passwordEntropyBits(options) };
  },

  fileList({ query }) {
    return requireVault().searchFiles(query);
  },

  /**
   * Import a document. The File object is transferred into this worker, so the
   * plaintext is read, padded, chunked and sealed here — it never passes through
   * the page. Chunks are written as they are produced, so a 2 GiB file never
   * exists in memory in one piece.
   */
  async fileImport({ file }) {
    const v = requireVault();
    const upload = v.beginFile(file.size, Date.now());
    const fileId = upload.fileId();
    const chunkSize = v.fileChunkSize();

    try {
      let index = 0;
      const drain = async () => {
        for (let c = upload.takeChunk(); c !== undefined; c = upload.takeChunk()) {
          await store.putChunk(fileId, index++, c);
        }
      };
      for (let offset = 0; offset < file.size; offset += chunkSize) {
        const slice = new Uint8Array(await file.slice(offset, offset + chunkSize).arrayBuffer());
        upload.push(slice);
        slice.fill(0); // drop our copy of the plaintext slice promptly
        await drain();
      }
      upload.finish(file.name, file.type || "application/octet-stream", Date.now());
      await drain();

      // The header is written last: until it exists the chunks are unreferenced,
      // so an interrupted import leaves no half-visible document.
      await store.putFileHeader(fileId, upload.header());
      v.commitFile(upload);
      chunkCounts.set(fileId, index);
      await sync.markDirty("file", fileId);
    } catch (e) {
      await store.purgeOrphanChunks(fileId);
      throw e;
    } finally {
      upload.free();
    }

    const found = v.searchFiles("").find((f: { id: string }) => f.id === fileId);
    if (!found) throw new Error("import failed");
    return found;
  },

  /** Decrypt a document for viewing or download. */
  async fileRead({ id }) {
    const v = requireVault();
    // Opening a document shows its contents, so it passes the same check as
    // showing a password.
    if (presence.enabled && Date.now() > presenceUntil) throw new Error(PRESENCE_REQUIRED);
    const header = await store.getFileHeader(id);
    if (!header) throw new Error("document not found");
    const dl = v.openFile(id, header);
    try {
      const total = dl.byteLength();
      if (total > MAX_INLINE_VIEW_BYTES) {
        throw new Error("document is too large to open in the app");
      }
      const out = new Uint8Array(total);
      let at = 0;
      for (let i = 0; i < dl.chunkCount(); i++) {
        const ct = await store.getChunk(id, i);
        if (!ct) throw new Error(`document is incomplete — chunk ${i} is missing`);
        const plain = dl.decryptChunk(i, ct);
        out.set(plain, at);
        at += plain.length;
        plain.fill(0);
      }
      if (at !== total) throw new Error("document length does not match its metadata");
      return { filename: dl.filename(), mimeType: dl.mimeType(), bytes: out, contentHash: dl.contentHash() };
    } finally {
      dl.free();
    }
  },

  async fileRemove({ id }) {
    const v = requireVault();
    const revision = (v.searchFiles("") as Array<{ id: string; revision: number }>).find((f) => f.id === id)?.revision ?? null;
    const chunkCount = v.removeFile(id);
    await store.deleteFile(id, chunkCount);
    if (revision !== null) await sync.markDeleted("file", id, revision + 1);
  },

  storageEstimate() {
    return store.storageEstimate();
  },

  async backupExport({ passphrase }) {
    const v = requireVault();
    const writer = new BackupWriter(v.header());
    try {
      let records = 0;
      for (const [id, envelope] of await store.allRecords()) {
        writer.addRecord(store.canonicalObjectId(id), recordRevisionOf(v, id), envelope);
        records++;
      }

      let files = 0;
      for (const [id, header] of await store.allFiles()) {
        const canonical = store.canonicalObjectId(id);
        const meta = (v.searchFiles("") as Array<{ id: string; revision: number }>).find((f) => f.id === id);
        writer.addFile(canonical, Number(meta?.revision ?? 1), header);
        // Chunks in order: a document's body is a STREAM, and a chunk out of
        // place fails to decrypt rather than decrypting into the wrong bytes.
        for (let i = 0; i < chunkCountOf(id); i++) {
          const chunk = await store.getChunk(id, i);
          if (!chunk) throw new Error(`document ${canonical} is missing part of its contents locally`);
          writer.addChunk(chunk);
        }
        files++;
      }

      const head = await integrity.getHead();
      if (head) writer.setManifest(Uint8Array.from(head.envelope));

      const container = writer.seal(passphrase, Date.now()); // zeroizes `passphrase`
      return { container, records, files };
    } finally {
      writer.free();
    }
  },

  async backupDescribe({ container }) {
    const d = BackupReader.describe(container) as {
      backupId: string;
      vaultId: string;
      keyGeneration: number;
      kdfMemoryMib: number;
    };
    // Three different situations, and calling them all "a different vault" is
    // how a restore onto an empty browser ends up looking like a warning. Which
    // one it is decides what the interface should say, so the worker says which.
    let relation: "same" | "different" | "none" = "none";
    const existing = await store.getHeader();
    if (existing) {
      try {
        relation = vault !== null && vault.vaultId() === d.vaultId ? "same" : "different";
      } catch {
        // A vault is here but locked, so we cannot compare ids without the key.
        relation = "different";
      }
    }
    return { ...d, relation };
  },

  async backupRestore({ container, passphrase }) {
    const reader = BackupReader.open(passphrase, container); // zeroizes `passphrase`
    try {
      // Everything currently here goes. A restore that merged would produce a
      // vault that is neither the backup nor what was here, and no one could
      // say which items came from where.
      lock(null);
      await store.wipe();
      await integrity.wipe();
      integrityFault = null;

      await store.putHeader(reader.vaultHeader());
      const records = reader.recordCount();
      for (let i = 0; i < records; i++) {
        await store.putRecord(reader.recordId(i), reader.recordEnvelope(i));
      }
      const files = reader.fileCount();
      for (let i = 0; i < files; i++) {
        const id = reader.fileId(i);
        await store.putFileHeader(id, reader.fileHeader(i));
        for (let c = 0; c < reader.fileChunkCount(i); c++) {
          await store.putChunk(id, c, reader.fileChunk(i, c));
        }
      }

      // The restored objects are not what the server holds, so the next sync has
      // to send them. The integrity baseline was wiped above, so that sync
      // treats the server's manifest as first contact rather than as a rollback.
      for (let i = 0; i < records; i++) await sync.markDirty("record", reader.recordId(i));
      for (let i = 0; i < files; i++) await sync.markDirty("file", reader.fileId(i));

      return { records, files, createdAt: reader.createdAt() };
    } finally {
      reader.free();
    }
  },

  // ------------------------------------------------ devices (Part III §4)

  async deviceState() {
    const v = requireVault();
    const d = await devices.myDevice();
    const roster = await devices.roster(v);
    const mine = roster.find((r) => r.pubkey === d.handle.signPublic());
    return {
      me: {
        signPub: d.handle.signPublic(),
        fingerprint: d.handle.fingerprint(),
        name: d.identity.name || devices.defaultDeviceName(),
      },
      standing: mine?.standing ?? ("unknown" as const),
      roster,
      signedIn: await sync.isAuthenticated(),
    };
  },

  async setDeviceName({ name }) {
    await devices.setDeviceName(name);
    syncSoon();
  },

  async enrolStart() {
    requireVault();
    return devices.enrolStart();
  },

  async enrolPoll() {
    const v = requireVault();
    const r = await devices.enrolPoll(v);
    if (r.status === "approved") syncSoon();
    return r;
  },

  async enrolments() {
    requireVault();
    return devices.enrolments();
  },

  async enrolClaim({ id }) {
    const v = requireVault();
    requireRecentPassphrase();
    return devices.enrolClaim(v, id);
  },

  async enrolApprove({ id }) {
    const v = requireVault();
    requireRecentPassphrase();
    await devices.enrolApprove(v, id);
    syncSoon();
  },

  async enrolReject({ id }) {
    await devices.enrolReject(id);
  },

  async revokeDevice({ pubkey, guardian }) {
    requireVault();
    if (guardian) await devices.revokeGuardian(pubkey);
    else await devices.queueRevoke(pubkey);
    syncSoon();
  },

  // -------------------------------------------- guardians, vault side (Part IX)

  async pairOpen() {
    const v = requireVault();
    requireRecentPassphrase();
    return devices.pairOpen(v);
  },

  async pairPoll() {
    return devices.pairPoll(requireVault());
  },

  async pairConfirm({ name }) {
    const v = requireVault();
    requireRecentPassphrase();
    await devices.pairConfirm(v, name);
    syncSoon();
  },

  async pairCancel() {
    devices.pairCancel();
  },

  async guardItem({ id, dual, allowSingle }) {
    await devices.guardItem(requireVault(), id, dual, allowSingle);
    syncSoon();
  },

  async guardedReveal({ id, mode }) {
    const v = requireVault();
    const out = await devices.requestReveal(v, id, (status) => emit({ event: "revealStatus", status }), mode);
    // The ratchet is already stored locally; it must reach the server promptly so
    // the revision the released Z opened stops existing there too.
    syncSoon();
    return out;
  },

  /**
   * Weak and reused passwords. Passwords are read and compared here, inside
   * the worker; only titles, ids and reasons go back to the page. Guarded
   * items are skipped: opening them needs their guardian.
   */
  async passwordHealth() {
    const v = requireVault();
    const summaries = v.search("") as Array<{ id: string; title: string; guarded: boolean }>;
    const open = summaries.filter((s) => !s.guarded);
    const report = checkHealth(open.map((s) => ({ id: s.id, title: s.title, password: v.reveal(s.id) as string })));
    return { ...report, guardedSkipped: summaries.length - open.length };
  },

  async guardianSummary() {
    const v = requireVault();
    const roster = await devices.roster(v);
    const guarded = (v.search("") as Array<{ guarded: boolean }>).filter((s) => s.guarded).length;
    return {
      guardians: roster.filter((r) => r.role === integrity.ROLE_GUARDIAN && r.standing === "approved").length,
      guarded,
      needingRecoveryRewrap: v.guardedNeedingRecoveryRewrap(),
    };
  },

  async downgradeWithRecovery({ words, passphrase }) {
    const v = requireVault();
    // Part IX, AT-61: losing every guardian and falling back on the recovery key
    // ends in a rotation, a roster reset and a new recovery key — the same
    // reasoning as recovery itself (Part V §3): the key was needed, so it may
    // have been exposed. The rotation re-wraps under this passphrase, so it is
    // checked first, before anything changes.
    if (!v.verifyPassphrase(passphrase.slice())) {
      passphrase.fill(0);
      throw new Error("That is not your current passphrase.");
    }
    const batch = v.downgradeWithRecovery(words, Date.now());
    const count = batch.count();
    for (let i = 0; i < count; i++) {
      await store.putRecord(batch.id(i), batch.envelope(i));
      await sync.markDirty("record", batch.id(i));
    }
    batch.free();
    // The guardians are lost, on the person's own account. Left in the roster,
    // anything guarded later would still be wrapped to them — and to whoever
    // now holds them.
    let guardiansRemoved = 0;
    for (const g of await devices.roster(v)) {
      if (g.role === integrity.ROLE_GUARDIAN && g.revokedAt === 0 && g.standing !== "revoked") {
        await devices.queueRevoke(g.pubkey);
        guardiansRemoved++;
      }
    }
    const rotated = await rotateUnder(v, passphrase);
    syncSoon();
    return { count, guardiansRemoved, words: rotated.words, keyGeneration: rotated.keyGeneration };
  },

  // ------------------------------------------------------- guardian mode

  async guardianStatus() {
    return devices.guardianStatus();
  },

  async guardianCreate({ name }) {
    if (await store.getHeader()) {
      // One browser, one role. A guardian that also held the vault would hold
      // both halves of every guarded item, which is exactly what Tier B forbids.
      throw new Error("this browser already holds a vault, so it cannot be a guardian for it");
    }
    await devices.guardianCreate(name);
  },

  async guardianRedeem({ code }) {
    return devices.guardianRedeem(code);
  },

  async guardianConfirm({ matches }) {
    await devices.guardianConfirm(matches);
  },

  async guardianInbox() {
    return devices.guardianInbox();
  },

  async guardianDecide({ requestId, approve, digits }) {
    await devices.guardianDecide(requestId, approve, digits);
  },

  async guardianClearLockout() {
    await devices.guardianClearLockout();
  },

  // ------------------------------------------- presence gate and export

  async setPresencePolicy({ policy: p }) {
    // Clamped here, not trusted from the page: the gate can be switched off, but
    // its grace window cannot be stretched past five minutes.
    presence = { enabled: Boolean(p.enabled), graceMs: Math.min(Math.max(p.graceMs, 10_000), 5 * 60_000) };
  },

  // Face / fingerprint and authenticator-app codes open the same gate as the
  // passphrase. Setting one up or removing it changes how this device protects
  // what it shows, so it needs the passphrase — never one of the others.

  async presenceMethods() {
    const v = requireVault();
    return { ...(await methods.status(v)), gateEnabled: presence.enabled };
  },

  async biometricRegisterBegin() {
    const v = requireVault();
    requireRecentPassphrase();
    return methods.biometricRegisterBegin(v.vaultId());
  },

  async biometricRegisterFinish(input) {
    const v = requireVault();
    requireRecentPassphrase();
    await methods.biometricRegisterFinish(v, input);
  },

  async biometricConfirmBegin() {
    return methods.biometricConfirmBegin(requireVault());
  },

  async biometricConfirmFinish(input) {
    const v = requireVault();
    await methods.biometricConfirmFinish(v, input);
    presenceUntil = Date.now() + presence.graceMs;
    return { ok: true as const };
  },

  async authenticatorSetupBegin() {
    requireVault();
    requireRecentPassphrase();
    return methods.authenticatorSetupBegin(devices.defaultDeviceName());
  },

  async authenticatorSetupFinish({ code }) {
    const v = requireVault();
    requireRecentPassphrase();
    await methods.authenticatorSetupFinish(v, code);
  },

  async authenticatorConfirm({ code }) {
    const v = requireVault();
    await methods.authenticatorConfirm(v, code);
    presenceUntil = Date.now() + presence.graceMs;
    return { ok: true as const };
  },

  async presenceMethodRemove({ kind }) {
    const v = requireVault();
    requireRecentPassphrase();
    if (kind === "biometric") await methods.biometricRemove(v);
    else await methods.authenticatorRemove(v);
  },

  async presenceConfirm({ passphrase }) {
    const v = requireVault();
    // The same lockout as unlocking: this check is reachable from the
    // extension's card on any site and from its popup, so guessing here must
    // cost what guessing at the lock screen costs (found 2026-10-15).
    const waitMs = await backoff.remainingMs();
    if (waitMs > 0) {
      passphrase.fill(0);
      throw new Error(`too many failed attempts — wait ${Math.ceil(waitMs / 1000)}s`);
    }
    const ok = v.verifyPassphrase(passphrase); // zeroizes `passphrase`
    if (ok) {
      await backoff.recordSuccess();
      presenceUntil = Date.now() + presence.graceMs;
      trustUntil = Date.now() + TRUST_WINDOW_MS;
    } else {
      await backoff.recordFailure();
    }
    return { ok };
  },

  async exportPlaintext({ passphrase, phrase }) {
    const v = requireVault();
    // Part V §6: unlocked, passphrase re-entered, a typed phrase, and a record of
    // it. Each gate is here, in the worker, so none of them is a page-side
    // formality that a script could skip.
    if (phrase.trim() !== "EXPORT MY VAULT") {
      passphrase.fill(0);
      throw new Error('type EXPORT MY VAULT exactly to confirm');
    }
    if (!v.verifyPassphrase(passphrase)) throw new Error("That is not your current passphrase.");

    const summaries = v.search("") as Array<{ id: string; guarded: boolean }>;
    let guarded = 0;
    const items = summaries.map((s) => {
      const view = v.view(s.id) as { title: string; username: string; url: string; notes: string; tags: string[]; createdAt: number; updatedAt: number };
      if (s.guarded) {
        guarded++;
        return {
          title: view.title,
          username: view.username,
          url: view.url,
          password: null,
          notes: null,
          tags: view.tags,
          guarded: true,
          createdAt: new Date(view.createdAt).toISOString(),
          updatedAt: new Date(view.updatedAt).toISOString(),
        };
      }
      return {
        title: view.title,
        username: view.username,
        url: view.url,
        password: v.reveal(s.id),
        notes: view.notes,
        tags: view.tags,
        guarded: false,
        createdAt: new Date(view.createdAt).toISOString(),
        updatedAt: new Date(view.updatedAt).toISOString(),
      };
    });
    const json = JSON.stringify(
      {
        format: "sns-vault-plaintext/1",
        warning:
          "THIS FILE IS NOT ENCRYPTED. Anyone who can read it can read every password in it. Import it where you need it, then delete it.",
        exportedAt: new Date().toISOString(),
        guardedItemsNote:
          guarded > 0
            ? `${guarded} guarded item(s) are listed without their password and notes. Open each with its guardian, or remove its guard, to export those fields.`
            : undefined,
        documentsNote: "Documents are not included. Download each one from the Documents list if you need it.",
        items,
      },
      null,
      2,
    );
    await endpoints.exportAudit().catch(() => undefined);
    return { json, count: items.length, guarded };
  },

  async attentionState() {
    requireVault();
    let deviceEnrolments = 0;
    try {
      deviceEnrolments = (await endpoints.attention()).deviceEnrolments;
    } catch {
      /* not signed in */
    }
    return { guardianRequests: 0, deviceEnrolments, newDevices: devices.recentAutoAdded() };
  },

  /** The person has seen the "New device added" notice. */
  dismissNewDevices() {
    devices.dismissAutoAdded();
  },

  async recoveryState() {
    const v = requireVault();
    return { hasKey: v.hasRecoveryKey(), keyGeneration: v.keyGeneration() };
  },

  async createRecoveryKey({ passphrase }) {
    const v = requireVault();
    // New recovery words are a complete second way into the vault, and issuing
    // them retires the ones already written down. Someone at an unlocked,
    // unattended screen must not be able to do either.
    if (!freshlyCreated) {
      if (!passphrase) throw new Error("enter your current passphrase to issue a new recovery key");
      if (!v.verifyPassphrase(passphrase)) throw new Error("That is not your current passphrase."); // zeroizes
    } else passphrase?.fill(0);
    freshlyCreated = false;
    const words = v.setRecoveryKey();
    // The wrapping lives in the header. Persisting it is not optional: without
    // it the words the user is about to write down open nothing.
    await store.putHeader(v.header());
    await pushHeader(v);
    return { words };
  },

  async changePassphrase({ current, passphrase }) {
    const v = requireVault();
    // Changing the passphrase also retires the recovery key; done by someone
    // else at an unlocked screen, it would lock the owner out completely.
    if (!v.verifyPassphrase(current)) {
      passphrase.fill(0);
      throw new Error("That is not your current passphrase.");
    }
    const had = v.hasRecoveryKey();
    v.changePassphrase(passphrase, "desktop"); // zeroizes `passphrase`
    await store.putHeader(v.header());
    await pushHeader(v);
    return { recoveryKeyRetired: had && !v.hasRecoveryKey() };
  },

  async rotateVault({ passphrase }) {
    const v = requireVault();
    // Rotation re-wraps the new vault key under whatever is typed here. It must
    // be the current passphrase: a typo would otherwise silently become the new
    // one, and someone else at an unlocked screen could choose it for the owner.
    if (!v.verifyPassphrase(passphrase.slice())) {
      passphrase.fill(0);
      throw new Error("That is not your current passphrase.");
    }
    return rotateUnder(v, passphrase);
  },

  async recoverCheck({ words }) {
    // Opens and immediately discards. This exists so the interface can tell
    // someone their key is right before asking them to choose a new passphrase,
    // rather than after.
    const header = await recoveryHeader();
    const attempt = RecoverySession.begin(words, header);
    attempt.free();
    return { ok: true as const };
  },

  async recoverComplete({ words, passphrase }) {
    const header = await recoveryHeader();
    const session = RecoverySession.begin(words, header);
    const stored = await collectStored(true);
    let result;
    try {
      result = session.finish(passphrase, "desktop", Date.now(), stored); // zeroizes `passphrase`
    } finally {
      stored.free();
      session.free();
    }
    try {
      const records = await persistRotation(result);
      lock(null);
      const out = {
        words: result.takeRecoveryWords() ?? "",
        keyGeneration: result.keyGeneration(),
        records,
      };
      return out;
    } finally {
      result.free();
    }
  },

  async syncState() {
    // Sync reads and writes local storage. If that is broken, say so plainly
    // rather than reporting a storage failure as a sync failure.
    const be = await store.backendStatus();
    const pending = await sync.pendingCounts();
    const cursor = await sync.getCursor();
    return {
      storageOk: be.kind === "indexeddb",
      authenticated: await sync.isAuthenticated(),
      cursor,
      pendingRecords: pending.records,
      pendingFiles: pending.files,
      lastSyncAt,
      lastError: lastSyncError,
    };
  },

  async signInSecondStep({ code }) {
    const p = pendingSecondStep;
    if (!p || Date.now() - p.at > SECOND_STEP_TTL_MS) {
      dropSecondStep();
      throw new Error("sign-in expired — start again");
    }
    const out = await endpoints.twoFactorVerify(p.ticket, code);
    pendingSecondStep = null;
    if (p.forVault) {
      // "Sign in and open": the account is signed in; now open the vault.
      const opened = await handlers.unlock({ passphrase: p.forVault });
      await rememberAccountName(p.label);
      return { usedRecoveryCode: out.usedRecoveryCode, opened };
    }
    await rememberAccountName(p.label);
    await startSyncingAfterSignIn();
    return { usedRecoveryCode: out.usedRecoveryCode, opened: null };
  },

  async accountTwoFactorStatus() {
    return endpoints.twoFactorStatus();
  },

  async accountTwoFactorSetup() {
    requireVault();
    requireRecentPassphrase();
    return endpoints.twoFactorSetup();
  },

  async accountTwoFactorEnable({ code }) {
    requireVault();
    requireRecentPassphrase();
    return endpoints.twoFactorEnable(code);
  },

  async accountTwoFactorDisable({ code }) {
    requireVault();
    requireRecentPassphrase();
    await endpoints.twoFactorDisable(code);
  },

  async accountRegister({ label, passphrase }) {
    await guardAccountName(label, "register");
    const out = await accountCeremony("key_register", label, passphrase);
    await rememberAccountName(label);
    await startSyncingAfterSignIn();
    return out;
  },

  async accountSignIn({ label, passphrase }) {
    await guardAccountName(label, "sign-in");
    const out = await accountCeremony("key_login", label, passphrase);
    await rememberAccountName(label);
    await startSyncingAfterSignIn();
    return out;
  },

  /**
   * A new browser, an existing vault: sign in to the account and open the vault
   * from the server's copy, with one passphrase typed once.
   *
   * The passphrase is used twice — once for the account key, once for the vault
   * key — so it is copied once here, inside the worker, and both copies are
   * zeroized by the core as each derivation finishes.
   */
  async signInAndOpen({ label, passphrase }) {
    if (await store.getHeader()) {
      passphrase.fill(0);
      throw new Error("this browser already holds a vault — unlock it instead");
    }
    const forVault = passphrase.slice();
    let signedIn: { label: string };
    try {
      signedIn = await accountCeremony("key_login", label, passphrase);
    } catch (e) {
      if (e instanceof Error && e.message === TWO_FACTOR_REQUIRED && pendingSecondStep) {
        // Opening waits for the code; the vault copy waits with it.
        pendingSecondStep.forVault = forVault;
      } else {
        forVault.fill(0);
      }
      throw e;
    }
    const opened = await handlers.unlock({ passphrase: forVault });
    await rememberAccountName(signedIn.label);
    return opened;
  },

  async signOut() {
    await endpoints.logout();
  },

  /**
   * The vault is already open: in the browser extension it keeps running in the
   * background while its tab is refreshed or reopened. Describe it again so the
   * page can show it without asking for the main password a second time.
   * Null when it is locked.
   */
  resume() {
    if (!vault) return null;
    const v = vault;
    return {
      count: v.count(),
      fileCount: v.fileCount(),
      kdfMemoryMib: v.kdfMemoryMib(),
      failed: [],
      filesFailed: [],
      keyPagesLocked: v.keyPagesLocked(),
    };
  },

  /**
   * Leave the old online copy behind and start a new one (the person forgot its
   * name, or it can no longer be opened). Needs the main password. Everything on
   * this device stays; every item is marked to be sent to the new online copy.
   */
  async startNewOnlineCopy({ passphrase }) {
    const v = requireVault();
    if (!v.verifyPassphrase(passphrase)) throw new Error("That's not your main password. Check Caps Lock and try again.");
    try {
      await endpoints.logout();
    } catch {
      /* not signed in, or offline: nothing to sign out of */
    }
    await integrity.forgetOnlineCopy();
    await integrity.setLocalSetting(ACCOUNT_NAME_SETTING, null);
    await sync.resetCursor();
    for (const [id] of await store.allRecords()) await sync.markDirty("record", id);
    for (const f of v.searchFiles("") as Array<{ id: string }>) await sync.markDirty("file", f.id);
    integrityFault = null;
    linkedThisSession = false;
  },

  async syncLink() {
    const v = requireVault();
    const linked = await sync.linkVault(v.header(), 1, 1);
    return { linked };
  },

  async syncNow() {
    const v = requireVault();
    refuseIfCompromised();
    // One sync at a time. A manual sync, a background one and an approval's
    // syncSoon can all be asked for together; running two would pull and push
    // the same objects twice and race on the cursor.
    if (syncInFlight) {
      // The running sync may have read its pending list before this change was
      // made. Run once more as soon as it ends, so the change is not left
      // waiting for the next timer.
      syncAgain = true;
      return syncInFlight;
    }
    syncInFlight = runSync(v).finally(() => {
      syncInFlight = null;
      if (syncAgain) {
        syncAgain = false;
        syncSoon();
      }
    });
    return syncInFlight;
  },

  async integrityState() {
    return {
      fault: integrityFault,
      // Without somewhere to remember the head between sessions, a rollback is
      // undetectable. Saying so is better than implying a check we cannot make.
      headPersisted: await integrity.available(),
      incidents: await integrity.incidents(),
      deviceCount: (await integrity.getHead())?.devices.length ?? 0,
    };
  },

  async clearIntegrityFault() {
    integrityFault = null;
    await integrity.clearIncidents();
  },

  async wipe() {
    lock(null);
    await store.wipe();
    // The head and this device's identity go with it. Leaving the head behind
    // would make a freshly created vault look like a rolled-back old one.
    await integrity.wipe();
    devices.forgetDevice();
    integrityFault = null;
    // The throttle lives in the database that was just deleted; drop the cached
    // copy too, so a newly created vault does not inherit an old penalty.
    backoff.reset();
  },
};

/** Methods that count as user activity. Timers and status polls must not. */
const ACTIVITY: ReadonlySet<Method> = new Set<Method>([
  "search",
  "view",
  "reveal",
  "save",
  "remove",
  "generate",
  "fileList",
  "fileImport",
  "fileRead",
  "fileRemove",
  "syncNow",
  // Used from the extension's popup and login card, with no vault tab in view:
  // that is use too, so the idle timer must not lock in the middle of it.
  "loginFill",
  "loginSave",
  "presenceConfirm",
]);

async function handle(request: Request, send: (r: Response) => void): Promise<void> {
  const { rid, method, params } = request;
  let reply: Response;
  try {
    await boot();
    const handler = handlers[method] as Handler<typeof method>;
    const result = await handler(params as never);
    if (ACTIVITY.has(method)) lastActivity = Date.now();
    reply = { rid, ok: true, result };
  } catch (e) {
    // Error text originates in the core's fixed messages or in our own throws;
    // neither ever contains secret material. A bare DOMException (IndexedDB,
    // WebAssembly) carries no useful message on its own, so its name is kept.
    let error: string;
    if (e instanceof DOMException) error = `${e.name}: ${e.message}`;
    else if (e instanceof Error) error = e.message;
    else error = String(e);
    reply = { rid, ok: false, error };
  }
  send(reply);
}

if (isShared) {
  (self as unknown as { onconnect: (e: MessageEvent) => void }).onconnect = (e) => {
    const port = e.ports[0]!;
    sharedPorts.add(port);
    port.onmessage = (ev: MessageEvent<Request>) => void handle(ev.data, (r) => port.postMessage(r));
    port.start();
  };
} else {
  self.onmessage = (ev: MessageEvent<Request>) => void handle(ev.data, (r) => self.postMessage(r));
}
