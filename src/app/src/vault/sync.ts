// Encrypted synchronisation (master spec, Part IV).
//
// Runs inside the vault worker. Everything crossing the wire is an envelope the
// server cannot open; the server orders and stores bytes and nothing else.
//
// **What the server can and cannot do to this, as of L6.** Substitution and
// rollback fail because the AAD binds the object id and revision (Part II §4).
// Withholding and replay now fail too: every sync verifies a signed manifest
// that enumerates every object, tombstones included, and links to the one before
// it (Part IV). A failed check is a hard stop — sync halts, the vault goes
// read-only, and the failed check is named on screen. It is never retried
// against the same endpoint, because an integrity failure is not a network
// blip.
//
// What remains: denial of service. A server can refuse to serve, and no
// cryptography fixes that. And a fork is only *detectable* — F1–F3 prove two
// irreconcilable histories exist; they do not reconcile them.

import { ApiError, endpoints } from "./api";
import * as integrity from "./integrity";
import type { DeviceRecord, Head, LeafRecord } from "./integrity";
import * as store from "./storage";

const CURSOR_KEY = "sync_cursor";
const DIRTY_RECORDS = "dirty_records";
const DIRTY_FILES = "dirty_files";
/** Deletions waiting to be sent, as "<id>@<tombstone revision>". */
const DELETED_RECORDS = "deleted_records";
const DELETED_FILES = "deleted_files";
/**
 * The body of a tombstone. It carries nothing — the deletion is the signed
 * manifest leaf (id, revision, is_tombstone), which a server cannot forge —
 * but every device must hash the same bytes, so it is fixed.
 */
const TOMBSTONE_BODY = new TextEncoder().encode("sns-vault/tombstone/v1");

export interface SyncResult {
  pulled: { records: number; files: number };
  pushed: { records: number; files: number };
  cursor: number;
  /** Objects the server returned that failed to decrypt. Surfaced, never hidden. */
  rejected: string[];
  /**
   * Objects changed here and on another device from the same starting point.
   * The server took the other device's change first, so that one was kept and
   * this device's change was discarded.
   */
  conflicts: string[];
}

export interface SyncState {
  linked: boolean;
  authenticated: boolean;
  cursor: number;
  pendingRecords: number;
  pendingFiles: number;
  lastError: string | null;
  lastSyncAt: number | null;
}

/**
 * Content hash for the server's records.
 *
 * At L5 the server treats this as an opaque label — it cannot verify anything,
 * and nothing trusts it. From L6 the authoritative hash is the core's BLAKE3
 * Merkle leaf, computed over the same bytes, and this helper goes away.
 */
async function digest(bytes: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes as BufferSource));
}

const b64 = {
  encode: (bytes: Uint8Array) => {
    let s = "";
    for (let i = 0; i < bytes.length; i += 0x8000) {
      s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    }
    return btoa(s);
  },
  decode: (text: string) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0)),
};

// ------------------------------------------------------------ local sync state

export async function getCursor(): Promise<number> {
  return (await store.getSyncNumber(CURSOR_KEY)) ?? 0;
}

async function setCursor(value: number): Promise<void> {
  await store.putSyncNumber(CURSOR_KEY, value);
}

/** Mark a local object as needing to be pushed. */
/**
 * Forget how far this device has read. The next sync pulls everything again —
 * used after this device adopts a vault key rotated elsewhere, when every copy
 * it holds was sealed under a key that no longer exists.
 */
/** Drop pending uploads for these objects (by any spelling of their id). */
export async function clearDirtyFor(ids: Set<string>): Promise<void> {
  const canon = new Set([...ids].map((id) => store.canonicalObjectId(id)));
  for (const kind of ["record", "file"] as const) {
    const key = kind === "record" ? DIRTY_RECORDS : DIRTY_FILES;
    const list = (await store.getSyncList(key)) ?? [];
    await clearDirty(kind, list.filter((id) => ids.has(id) || canon.has(store.canonicalObjectId(id))));
  }
}

export async function resetCursor(): Promise<void> {
  await setCursor(0);
}

// The pending lists are read, changed and written back. Two changes running at
// once (a save during a sync) would each write back their own copy and drop the
// other's, so every change goes through this one queue.
let listQueue: Promise<unknown> = Promise.resolve();
function withLists<T>(change: () => Promise<T>): Promise<T> {
  const run = listQueue.then(change);
  listQueue = run.catch(() => undefined);
  return run;
}

export function markDirty(kind: "record" | "file", id: string): Promise<void> {
  return withLists(async () => {
    const key = kind === "record" ? DIRTY_RECORDS : DIRTY_FILES;
    const set = new Set((await store.getSyncList(key)) ?? []);
    set.add(id);
    await store.putSyncList(key, [...set]);
  });
}

function clearDirty(kind: "record" | "file", ids: string[]): Promise<void> {
  return withLists(async () => {
    const key = kind === "record" ? DIRTY_RECORDS : DIRTY_FILES;
    const set = new Set((await store.getSyncList(key)) ?? []);
    for (const id of ids) set.delete(id);
    await store.putSyncList(key, [...set]);
  });
}

/**
 * An object was deleted here: send a tombstone at the next sync, so the
 * deletion reaches the online copy and every other device (found 2026-10-15:
 * deletions stayed local and came back). `revision` is the one after the last
 * this device held.
 */
export function markDeleted(kind: "record" | "file", id: string, revision: number): Promise<void> {
  return withLists(async () => {
    const dirtyKey = kind === "record" ? DIRTY_RECORDS : DIRTY_FILES;
    const dirty = new Set((await store.getSyncList(dirtyKey)) ?? []);
    dirty.delete(id);
    await store.putSyncList(dirtyKey, [...dirty]);
    const key = kind === "record" ? DELETED_RECORDS : DELETED_FILES;
    const canon = store.canonicalObjectId(id);
    const list = ((await store.getSyncList(key)) ?? []).filter((e) => parseDeleted(e)?.id !== canon);
    list.push(`${canon}@${revision}`);
    await store.putSyncList(key, list);
  });
}

function parseDeleted(entry: string): { id: string; revision: number } | null {
  const at = entry.lastIndexOf("@");
  const revision = Number(entry.slice(at + 1));
  return at > 0 && Number.isInteger(revision) && revision > 0 ? { id: entry.slice(0, at), revision } : null;
}

function clearDeleted(kind: "record" | "file", entries: string[]): Promise<void> {
  return withLists(async () => {
    const key = kind === "record" ? DELETED_RECORDS : DELETED_FILES;
    const drop = new Set(entries);
    await store.putSyncList(key, ((await store.getSyncList(key)) ?? []).filter((e) => !drop.has(e)));
  });
}

export async function pendingCounts(): Promise<{ records: number; files: number }> {
  return {
    records: ((await store.getSyncList(DIRTY_RECORDS)) ?? []).length + ((await store.getSyncList(DELETED_RECORDS)) ?? []).length,
    files: ((await store.getSyncList(DIRTY_FILES)) ?? []).length + ((await store.getSyncList(DELETED_FILES)) ?? []).length,
  };
}

// ------------------------------------------------------------ account linking

export async function isAuthenticated(): Promise<boolean> {
  try {
    return (await endpoints.session()).authenticated;
  } catch {
    return false;
  }
}

/**
 * Publish this vault's header to the server, or adopt the one already there.
 *
 * The header holds the wrapped vault key. Uploading it changes nothing about who
 * can open the vault: without the passphrase it is inert.
 */
export async function linkVault(localHeader: Uint8Array, formatVersion: number, keyGeneration: number): Promise<"created" | "exists"> {
  try {
    await endpoints.getVault();
    return "exists";
  } catch (e) {
    if (!(e instanceof ApiError) || e.status !== 404) throw e;
  }
  await endpoints.createVault(formatVersion, keyGeneration, b64.encode(localHeader));
  return "created";
}

/**
 * The vault header held by the server, if this account has one.
 *
 * This is what makes the server a real backup rather than a convenience: with the
 * header and the passphrase, a browser that has lost everything locally — or
 * never had anywhere to store it — can open the vault again. The header holds the
 * *wrapped* vault key, so it is useless to anyone without the passphrase.
 */
/**
 * Which key generation the server's copy is on, without downloading the
 * header. For the checks that run on every sync and at unlock; null when there
 * is no session or no vault on the server.
 */
export async function remoteGeneration(): Promise<number | null> {
  try {
    return (await endpoints.getVaultGeneration()).keyGeneration;
  } catch (e) {
    if (e instanceof ApiError && (e.status === 404 || e.status === 401)) return null;
    throw e;
  }
}

export async function remoteHeader(): Promise<{ header: Uint8Array; keyGeneration: number } | null> {
  try {
    const v = await endpoints.getVault();
    return { header: b64.decode(v.header), keyGeneration: v.keyGeneration };
  } catch (e) {
    if (e instanceof ApiError && (e.status === 404 || e.status === 401)) return null;
    throw e;
  }
}

/**
 * As remoteHeader, but tells "signed out" apart from "no vault": opening a
 * vault must never say an account has no vault when the truth is that this
 * browser's sign-in was not accepted.
 */
export async function remoteHeaderOrSignedOut(): Promise<{ header: Uint8Array; keyGeneration: number } | null | "signed-out"> {
  try {
    const v = await endpoints.getVault();
    return { header: b64.decode(v.header), keyGeneration: v.keyGeneration };
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) return "signed-out";
    if (e instanceof ApiError && e.status === 404) return null;
    throw e;
  }
}

/**
 * Replace the server's copy of the vault header after a rotation or a
 * passphrase change.
 *
 * The header holds the wrapped vault key and the recovery wrapping. Both are
 * inert without a secret the server has never seen, which is why replacing it
 * needs no more ceremony than a session.
 */
export async function replaceRemoteHeader(header: Uint8Array, keyGeneration: number): Promise<void> {
  await endpoints.replaceHeader(b64.encode(header), keyGeneration);
}

// ------------------------------------------------------------ integrity (L6)

/** Re-exported so callers need not reach into the integrity module. */
export type LeafRecordOut = LeafRecord;

export const KIND_RECORD = 1;
export const KIND_FILE = 2;

/**
 * Thrown when a manifest check fails.
 *
 * Distinct from every other error on purpose: callers must be unable to catch a
 * network failure and an integrity failure with one branch. One is retried, the
 * other must never be.
 */
export class IntegrityError extends Error {
  constructor(
    readonly check: string,
    message: string,
  ) {
    super(message);
    this.name = "IntegrityError";
  }
}

/**
 * The check's name from the core's message, e.g. "V9", or null when this is not
 * an integrity verdict at all.
 *
 * The distinction matters: a bug in our own marshalling must not be reported to
 * the user as "your server is attacking you". It still stops the sync — an error
 * during verification means nothing was verified — but it is not latched as an
 * attack and it does not go in the incident log.
 */
function checkName(message: string): string | null {
  return /integrity check (\w+) failed/.exec(message)?.[1] ?? null;
}

/**
 * The core operations this module needs. Passed in rather than imported so the
 * signing key stays where it belongs — inside the session, in the worker.
 */
export interface IntegrityOps {
  contentHash: (bytes: Uint8Array) => string;
  /**
   * This device's identity (L7): its own Ed25519 and X25519 keys, and — for a
   * device that existed before L7 — the VEK-derived key its old roster entry
   * was published under, so that entry can be found and replaced.
   */
  me: { signPub: string; dhPub: string; legacyPub: string; name: string; nameEnc: string };
  vaultId: string;
  verifyManifest: (
    envelope: Uint8Array,
    ourDevice: string,
    ourLegacyDevice: string,
    lastCounter: number,
    lastHash: string,
    lastEnvelope: Uint8Array | undefined,
    leaves: LeafRecord[],
    liveBefore: LeafRecord[],
  ) => { counter: number; envelopeHash: string; devices: DeviceRecord[] };
  publishManifest: (
    authorDevice: string,
    counter: number,
    prevHash: string,
    createdAt: number,
    leaves: LeafRecord[],
    devices: DeviceRecord[],
  ) => Uint8Array;
  signAttestation: (counter: number, envelopeHash: string, at: number) => string;
  /** This device signing an approval of itself — only ever as the first device. */
  selfApproval: (role: number, approvedAt: number) => string;
  checkFork: (ours: unknown, echoed: unknown, others: unknown[]) => void;
  /** A roster name opened with this vault's key, or null if it does not open. */
  openName: (nameEnc: string) => string | null;
}

const ZERO_KEY = "0".repeat(64);

const ZERO_HASH = "0".repeat(64);

/** Upper bound on attestations the client will verify in one sync. */
const MAX_ATTESTATIONS = 64;

/** Apply a change to the leaf set, replacing any earlier leaf for that object. */
function leafKey(kind: number, id: string): string {
  return `${kind}:${id}`;
}

function applyLeaf(leaves: Map<string, LeafRecord>, leaf: LeafRecord): void {
  leaves.set(leafKey(leaf.kind, leaf.id), leaf);
}

/** What happened to one object the server sent. */
type Applied = "applied" | "rejected" | "same" | "kept-local";

/** An object's place in its history: its revision, then the key generation it is sealed under. */
export interface Version {
  revision: number;
  generation: number;
}

function compareVersions(a: Version, b: Version): number {
  return a.revision !== b.revision ? a.revision - b.revision : a.generation - b.generation;
}

/**
 * Whether a remote copy may replace the local one.
 *
 * Objects are ordered by revision and then by key generation: a vault-key
 * rotation rewrites every object under a new generation without changing its
 * revision (a rotation is not an edit), and that rewrite must supersede the
 * copy it replaces.
 *
 * Newer remote: take it. Same version: it is this device's own push echoed
 * back — unless this device has since changed it locally, in which case both
 * sides moved from the same base and the server's copy wins (ours would be
 * refused as stale). Older remote: never; the local copy is newer.
 */
export function localVersusRemote(local: Version | null, remote: Version, dirty: boolean): "take-remote" | "same" | "kept-local" {
  if (local === null) return "take-remote";
  const order = compareVersions(remote, local);
  if (order > 0) return "take-remote";
  if (order === 0) return dirty ? "take-remote" : "same";
  return "kept-local";
}

function leafList(leaves: Map<string, LeafRecord>): LeafRecord[] {
  return [...leaves.values()];
}

/** Leaves in a fixed order, for comparison. */
function byKey(leaves: LeafRecord[]): LeafRecord[] {
  return [...leaves].sort((x, y) => (leafKey(x.kind, x.id) < leafKey(y.kind, y.id) ? -1 : 1));
}

/** JSON with object keys sorted, so two equal values always compare equal. */
function canonicalJson(value: unknown): string {
  return JSON.stringify(value, (_k, v: unknown) =>
    v && typeof v === "object" && !Array.isArray(v)
      ? Object.fromEntries(Object.entries(v as Record<string, unknown>).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
      : v,
  );
}

function leafMap(leaves: LeafRecord[]): Map<string, LeafRecord> {
  return new Map(leaves.map((l) => [`${l.kind}:${l.id}`, l]));
}

// ------------------------------------------------------------ the sync itself

/**
 * One full cycle, in the only order that can be verified.
 *
 * **Pull and verify before pushing.** The manifest on the server describes the
 * server's state. Verifying it has to happen against that state, so anything of
 * ours that has not been pushed yet must not be in the comparison. Pushing first
 * would put objects in our leaf set that the signed manifest could not possibly
 * know about, and every sync with a pending edit would look like an attack.
 *
 * So: pull, verify, push, publish a new manifest covering the result, attest to
 * it. Five phases, and a failure in phase two stops all of them.
 *
 * The price of this order is that a pulled object can land on top of a local
 * edit. `admitRecord` refuses a revision that is not newer than what we hold, so
 * the local edit survives and stays pending; proper field-level conflict
 * resolution is L6's remaining UI work and is listed as such.
 */
export async function syncOnce(opts: {
  /** Decrypts and admits a pulled envelope; returns false if it fails to open. */
  admitRecord: (id: string, envelope: Uint8Array) => boolean;
  admitFile: (id: string, header: Uint8Array, revision: number) => boolean;
  /**
   * This device changed a record that another device also changed, and the
   * server took theirs. Called before theirs replaces ours, to keep ours as a
   * separate copy — so neither edit is lost (found 2026-10-15).
   */
  keepConflictCopy?: (id: string) => Promise<void>;
  forgetRecord: (id: string) => void;
  forgetFile: (id: string) => void;
  /** Revision of a locally-held object, from the core. Null if it is gone. */
  recordRevision: (id: string) => number | null;
  /** The vault key generation every loaded object is sealed under. */
  keyGeneration: () => number;
  fileMeta: (id: string) => { revision: number; chunkCount: number } | null;
  /** Core operations for the manifest. Absent means integrity is unavailable. */
  integrity?: IntegrityOps;
  /**
   * Every object this device currently holds, as leaves.
   *
   * Used once: to seed the baseline when this device has never verified a
   * manifest. Without it a vault that predates L6 would publish a manifest
   * claiming to hold nothing, and everything already in it would sit outside
   * the commitment — withholding those objects would then go unnoticed forever.
   */
  localLeaves?: () => Promise<LeafRecord[]>;
}): Promise<SyncResult> {
  const rejected: string[] = [];
  const pushed = { records: 0, files: 0 };
  const pulled = { records: 0, files: 0 };
  const ops = opts.integrity;

  // The leaf set as of the last manifest we verified. This is the baseline
  // everything below is measured against, and it lives outside the synced
  // database so the server cannot move it.
  const stored = await integrity.syncedLeaves();
  const head0 = await integrity.getHead();
  const baseline = leafMap(
    stored.length === 0 && head0 === null && opts.localLeaves ? await opts.localLeaves() : stored,
  );
  const liveBefore = leafList(baseline).filter((l) => !l.isTombstone);
  const device = await integrity.deviceIdentity();

  // ---- 1. pull ----------------------------------------------------------
  // No verified head and nothing confirmed: this device has never completed a
  // sync, so a leftover cursor (the integrity store was cleared, the vault
  // store was not) would hide objects the manifest names and raise a false V9.
  // Pulling from the start is always safe — it only fetches more.
  const since = head0 === null && stored.length === 0 ? 0 : await getCursor();
  const delta = await endpoints.pull(since);

  // Everything the server says changed, folded onto the baseline. Built before
  // anything is written to storage: if verification fails, nothing was applied.
  const expected = new Map(baseline);
  const incoming: Array<{ leaf: LeafRecord; apply: () => Promise<Applied> }> = [];

  // What this device has changed and not yet pushed. A pull must never replace
  // a newer local copy with an older remote one: the delta can echo back this
  // device's own earlier push (its cursor trails its own writes), and applying
  // that echo would silently undo the local change — a guardian ratchet among
  // them — and then wedge every later push on a stale revision.
  const dirtyAtPull = {
    records: new Set(((await store.getSyncList(DIRTY_RECORDS)) ?? []).map((id) => store.canonicalObjectId(id))),
    files: new Set(((await store.getSyncList(DIRTY_FILES)) ?? []).map((id) => store.canonicalObjectId(id))),
  };
  const conflicts: string[] = [];

  for (const r of delta.records) {
    const envelope = b64.decode(r.envelope);
    const leaf: LeafRecord = {
      kind: KIND_RECORD,
      id: r.id,
      // Coerced because a 64-bit column can reach us as a string. The core
      // refuses a leaf whose revision is not a number, which is the right
      // behaviour and a confusing way to find out.
      revision: Number(r.revision),
      isTombstone: r.is_tombstone,
      contentHash: ops ? ops.contentHash(envelope) : "",
    };
    applyLeaf(expected, leaf);
    incoming.push({
      leaf,
      apply: async () => {
        if (r.is_tombstone) {
          opts.forgetRecord(r.id);
          await store.deleteRecord(r.id);
          await clearDirty("record", [r.id]);
          pulled.records++;
          return "applied";
        }
        const localRev = opts.recordRevision(r.id);
        const verdict = localVersusRemote(
          localRev === null ? null : { revision: localRev, generation: opts.keyGeneration() },
          { revision: leaf.revision, generation: Number(r.key_generation ?? 1) },
          dirtyAtPull.records.has(r.id),
        );
        if (verdict !== "take-remote") return verdict;
        if (dirtyAtPull.records.has(r.id) && localRev !== null) await opts.keepConflictCopy?.(r.id).catch(() => undefined);
        // The core decrypts with AAD built from the id and revision we asked
        // for, so a substituted or rolled-back envelope fails here rather than
        // being stored (V11).
        if (!opts.admitRecord(r.id, envelope)) {
          rejected.push(r.id);
          return "rejected";
        }
        await store.putRecord(r.id, envelope);
        if (dirtyAtPull.records.has(r.id)) {
          // Another device changed it too, and the server took theirs first.
          // Theirs is kept; pushing ours would be refused as stale forever.
          conflicts.push(r.id);
          await clearDirty("record", [r.id]);
        }
        pulled.records++;
        return "applied";
      },
    });
  }

  for (const f of delta.files) {
    const header = b64.decode(f.header);
    const leaf: LeafRecord = {
      kind: KIND_FILE,
      id: f.id,
      revision: Number(f.revision),
      isTombstone: f.is_tombstone,
      contentHash: ops ? ops.contentHash(header) : "",
    };
    applyLeaf(expected, leaf);
    incoming.push({
      leaf,
      apply: async () => {
        if (f.is_tombstone) {
          opts.forgetFile(f.id);
          await store.deleteFile(f.id, f.chunk_count);
          await clearDirty("file", [f.id]);
          pulled.files++;
          return "applied";
        }
        const localRev = opts.fileMeta(f.id)?.revision ?? null;
        const verdict = localVersusRemote(
          localRev === null ? null : { revision: localRev, generation: opts.keyGeneration() },
          { revision: leaf.revision, generation: Number(f.key_generation ?? 1) },
          dirtyAtPull.files.has(f.id),
        );
        if (verdict !== "take-remote") return verdict;
        if (!opts.admitFile(f.id, header, Number(f.revision))) {
          rejected.push(f.id);
          return "rejected";
        }
        if (dirtyAtPull.files.has(f.id)) {
          conflicts.push(f.id);
          await clearDirty("file", [f.id]);
        }
        await store.putFileHeader(f.id, header);
        for (let i = 0; i < f.chunk_count; i++) {
          if (await store.getChunk(f.id, i)) continue;
          const { ciphertext } = await endpoints.getChunk(f.id, i);
          await store.putChunk(f.id, i, b64.decode(ciphertext));
        }
        pulled.files++;
        return "applied";
      },
    });
  }

  // ---- 2. verify --------------------------------------------------------
  let head = head0;
  let verifiedCounter = 0;

  if (ops) {
    const remote = await endpoints.getManifest();

    if (remote.envelope === null) {
      // No manifest yet. Either this vault predates L6 or we are its first
      // device. Trust on first use, and only when the server is also claiming
      // nothing we have not seen: if we already hold a head, a server that has
      // "lost" the manifest is not a fresh start, it is a rollback.
      if (head) {
        throw new IntegrityError("V3", "the server no longer has the manifest this device last verified");
      }
    } else {
      const envelope = b64.decode(remote.envelope);
      try {
        const v = ops.verifyManifest(
          envelope,
          ops.me.signPub,
          ops.me.legacyPub,
          head?.counter ?? 0,
          head?.envelopeHash ?? ZERO_HASH,
          head ? Uint8Array.from(head.envelope) : undefined,
          leafList(expected),
          liveBefore,
        );
        verifiedCounter = v.counter;
        head = { counter: v.counter, envelopeHash: v.envelopeHash, envelope: [...envelope], devices: v.devices };
        await integrity.setHead(head);
      } catch (e) {
        const message = e instanceof Error ? e.message : String(e);
        const check = checkName(message);
        if (check === null) throw e;
        await integrity.recordIncident(check, message);
        throw new IntegrityError(check, message);
      }
    }
  }

  // ---- 3. apply what was verified ---------------------------------------
  const confirmed = new Map(baseline);
  for (const item of incoming) {
    // "same" is the server echoing exactly what this device holds: it is part
    // of the confirmed state even though nothing needed writing.
    const outcome = await item.apply();
    if (outcome === "applied" || outcome === "same") applyLeaf(confirmed, item.leaf);
  }
  await setCursor(delta.cursor);

  // ---- 4. push ----------------------------------------------------------
  // A pending entry the verified server state already holds — the same bytes,
  // or a later revision — is not pending: it reached the server on an earlier
  // sync whose confirmation was lost. Resending it could only be refused as
  // stale. "The same bytes" matters: a rotation rewrites an object under a new
  // key at the same revision, and that copy is very much still pending.
  const alreadyThere = (kind: number, id: string, revision: number | null, bytes: Uint8Array | undefined) => {
    const leaf = expected.get(leafKey(kind, store.canonicalObjectId(id)));
    if (revision === null || leaf === undefined || leaf.isTombstone) return false;
    if (leaf.revision > revision) return true;
    return leaf.revision === revision && ops !== undefined && bytes !== undefined && leaf.contentHash === ops.contentHash(bytes);
  };
  const settled: { records: string[]; files: string[] } = { records: [], files: [] };
  for (const id of (await store.getSyncList(DIRTY_RECORDS)) ?? []) {
    if (alreadyThere(KIND_RECORD, id, opts.recordRevision(id), (await store.getRecord(id)) ?? undefined)) settled.records.push(id);
  }
  for (const id of (await store.getSyncList(DIRTY_FILES)) ?? []) {
    if (alreadyThere(KIND_FILE, id, opts.fileMeta(id)?.revision ?? null, (await store.getFileHeader(id)) ?? undefined)) settled.files.push(id);
  }
  if (settled.records.length > 0) await clearDirty("record", settled.records);
  if (settled.files.length > 0) await clearDirty("file", settled.files);

  const dirtyRecords = (await store.getSyncList(DIRTY_RECORDS)) ?? [];
  const dirtyFiles = (await store.getSyncList(DIRTY_FILES)) ?? [];

  // Deletions. One the server never had, or one overtaken by a later revision
  // (another device changed the object after this one deleted it — that change
  // wins and comes back on the next pull), is not sent.
  const tombstones = { records: [] as string[], files: [] as string[] };
  const dropTombstones = { records: [] as string[], files: [] as string[] };
  for (const kind of ["records", "files"] as const) {
    const entries = (await store.getSyncList(kind === "records" ? DELETED_RECORDS : DELETED_FILES)) ?? [];
    for (const entry of entries) {
      const d = parseDeleted(entry);
      const leaf = d && expected.get(leafKey(kind === "records" ? KIND_RECORD : KIND_FILE, d.id));
      if (!d || !leaf || leaf.revision >= d.revision) dropTombstones[kind].push(entry);
      else tombstones[kind].push(entry);
    }
  }
  if (dropTombstones.records.length > 0) await clearDeleted("record", dropTombstones.records);
  if (dropTombstones.files.length > 0) await clearDeleted("file", dropTombstones.files);

  /** A manifest went up with the push: step 5 has nothing left to publish. */
  let published = false;
  if (dirtyRecords.length > 0 || dirtyFiles.length > 0 || tombstones.records.length > 0 || tombstones.files.length > 0) {
    const records = [];
    const pushedLeaves: LeafRecord[] = [];
    // The revision each pending object was sent at. One saved again while the
    // push was on its way stays pending (found 2026-10-15: that later save was
    // marked done and never sent).
    const sentRecord = new Map<string, number>();
    const sentFile = new Map<string, number>();
    for (const id of dirtyRecords) {
      const revision = opts.recordRevision(id);
      const envelope = await store.getRecord(id);
      if (revision === null || !envelope) continue; // deleted locally before the push
      sentRecord.set(id, revision);
      const wireId = store.canonicalObjectId(id);
      records.push({
        id: wireId,
        revision,
        keyGeneration: opts.keyGeneration(),
        envelope: b64.encode(envelope),
        contentHash: b64.encode(await digest(envelope)),
        isTombstone: false,
      });
      pushedLeaves.push({
        kind: KIND_RECORD,
        id: wireId,
        revision,
        isTombstone: false,
        contentHash: ops ? ops.contentHash(envelope) : "",
      });
    }

    const files = [];
    for (const id of dirtyFiles) {
      const meta = opts.fileMeta(id);
      const header = await store.getFileHeader(id);
      if (!meta || !header) continue;
      sentFile.set(id, meta.revision);
      let bytes = 0;
      for (let i = 0; i < meta.chunkCount; i++) {
        bytes += (await store.getChunk(id, i))?.length ?? 0;
      }
      const wireId = store.canonicalObjectId(id);
      files.push({
        id: wireId,
        revision: meta.revision,
        keyGeneration: opts.keyGeneration(),
        header: b64.encode(header),
        contentHash: b64.encode(await digest(header)),
        chunkCount: meta.chunkCount,
        ciphertextBytes: bytes,
        isTombstone: false,
      });
      pushedLeaves.push({
        kind: KIND_FILE,
        id: wireId,
        revision: meta.revision,
        isTombstone: false,
        contentHash: ops ? ops.contentHash(header) : "",
      });
    }

    const tombstoneHash = b64.encode(await digest(TOMBSTONE_BODY));
    for (const entry of tombstones.records) {
      const d = parseDeleted(entry)!;
      records.push({
        id: d.id,
        revision: d.revision,
        keyGeneration: opts.keyGeneration(),
        envelope: b64.encode(TOMBSTONE_BODY),
        contentHash: tombstoneHash,
        isTombstone: true,
      });
      pushedLeaves.push({ kind: KIND_RECORD, id: d.id, revision: d.revision, isTombstone: true, contentHash: ops ? ops.contentHash(TOMBSTONE_BODY) : "" });
    }
    for (const entry of tombstones.files) {
      const d = parseDeleted(entry)!;
      files.push({
        id: d.id,
        revision: d.revision,
        keyGeneration: opts.keyGeneration(),
        header: b64.encode(TOMBSTONE_BODY),
        contentHash: tombstoneHash,
        chunkCount: 0,
        ciphertextBytes: 0,
        isTombstone: true,
      });
      pushedLeaves.push({ kind: KIND_FILE, id: d.id, revision: d.revision, isTombstone: true, contentHash: ops ? ops.contentHash(TOMBSTONE_BODY) : "" });
    }

    if (records.length > 0 || files.length > 0) {
      // The manifest naming what the server will hold after this push, signed
      // now and sent WITH the push: the server stores both in one transaction.
      let signed: { head: Head; leaves: LeafRecord[]; edits: Awaited<ReturnType<typeof integrity.rosterEdits>> } | null = null;
      let manifest: { counter: number; envelope: string; envelopeHash: string } | undefined;
      if (ops) {
        const after = new Map(confirmed);
        for (const leaf of pushedLeaves) applyLeaf(after, leaf);
        const leaves = leafList(after);
        const edits = await integrity.rosterEdits();
        const roster = rosterFor(ops, device.platform, head, edits);
        const counter = Math.max(verifiedCounter, head?.counter ?? 0) + 1;
        const envelope = ops.publishManifest(ops.me.signPub, counter, head?.envelopeHash ?? ZERO_HASH, Date.now(), leaves, roster);
        const envelopeHash = ops.contentHash(envelope);
        manifest = { counter, envelope: b64.encode(envelope), envelopeHash: b64.encode(hexToBytes(envelopeHash)) };
        signed = { head: { counter, envelopeHash, envelope: [...envelope], devices: roster }, leaves, edits };
      }
      // A client-generated operation id makes the push idempotent: a retry after
      // a dropped response cannot apply it twice.
      try {
        await endpoints.push({ operationId: crypto.randomUUID(), records, files, manifest });
      } catch (e) {
        // Another device pushed or published first: nothing here was stored.
        // Everything stays pending; the next sync pulls theirs and tries again.
        if (e instanceof ApiError && e.status === 409) return { pulled, pushed, cursor: delta.cursor, rejected, conflicts };
        throw e;
      }
      pushed.records = records.length;
      pushed.files = files.length;
      for (const leaf of pushedLeaves) applyLeaf(confirmed, leaf);
      if (signed && ops) {
        head = signed.head;
        await integrity.setHead(head);
        await integrity.setSyncedLeaves(signed.leaves);
        if (signed.edits.upserts.length > 0 || signed.edits.revoke.length > 0) {
          await integrity.setRosterEdits({ upserts: [], revoke: [] });
        }
        verifiedCounter = head.counter;
        await attest(ops, head.counter, head.envelopeHash);
        published = true;
      }
    }

    // Chunk bodies are uploaded after the file is registered, and are idempotent
    // on (file, index, hash), so an interrupted upload simply resumes.
    for (const f of files) {
      for (let i = 0; i < f.chunkCount; i++) {
        const ct = await store.getChunk(f.id, i);
        if (!ct) continue;
        const chunkHash = await digest(ct);
        await endpoints.putChunk(f.id, i, b64.encode(ct), b64.encode(chunkHash));
      }
    }

    await clearDirty(
      "record",
      dirtyRecords.filter((id) => !sentRecord.has(id) || opts.recordRevision(id) === sentRecord.get(id)),
    );
    await clearDirty(
      "file",
      dirtyFiles.filter((id) => !sentFile.has(id) || (opts.fileMeta(id)?.revision ?? null) === sentFile.get(id)),
    );
    if (tombstones.records.length > 0) await clearDeleted("record", tombstones.records);
    if (tombstones.files.length > 0) await clearDeleted("file", tombstones.files);
  }

  // ---- 5. publish and attest --------------------------------------------
  if (ops && !published) {
    const leaves = leafList(confirmed);
    const edits = await integrity.rosterEdits();
    const roster = rosterFor(ops, device.platform, head, edits);

    // Nothing to say: the manifest just verified is the server's current one,
    // and it already commits to exactly these objects and this roster. A new
    // manifest would differ only in its counter — and a device that syncs every
    // minute would mint one a minute. Attest the current head instead, which is
    // all fork detection needs from us.
    if (
      head !== null &&
      verifiedCounter === head.counter &&
      rejected.length === 0 &&
      canonicalJson(byKey(leaves)) === canonicalJson(byKey(leafList(expected))) &&
      canonicalJson(roster) === canonicalJson(head.devices)
    ) {
      await integrity.setSyncedLeaves(leaves);
      if (edits.upserts.length > 0 || edits.revoke.length > 0) {
        await integrity.setRosterEdits({ upserts: [], revoke: [] });
      }
      await attest(ops, head.counter, head.envelopeHash);
      return { pulled, pushed, cursor: delta.cursor, rejected, conflicts };
    }

    const counter = Math.max(verifiedCounter, head?.counter ?? 0) + 1;
    const envelope = ops.publishManifest(
      ops.me.signPub,
      counter,
      head?.envelopeHash ?? ZERO_HASH,
      Date.now(),
      leaves,
      roster,
    );
    const envelopeHash = ops.contentHash(envelope);

    try {
      await endpoints.putManifest(counter, b64.encode(envelope), b64.encode(hexToBytes(envelopeHash)));
    } catch (e) {
      // Another device published first. Not an attack: the next sync picks up
      // its manifest and verifies against it.
      if (!(e instanceof ApiError) || e.status !== 409) throw e;
      return { pulled, pushed, cursor: delta.cursor, rejected, conflicts };
    }

    head = { counter, envelopeHash, envelope: [...envelope], devices: roster };
    await integrity.setHead(head);
    await integrity.setSyncedLeaves(leaves);
    // The approvals and revocations this device decided on are now in a signed
    // manifest the server has accepted. They stop being pending edits.
    if (edits.upserts.length > 0 || edits.revoke.length > 0) {
      await integrity.setRosterEdits({ upserts: [], revoke: [] });
    }

    await attest(ops, counter, envelopeHash);
  }

  return { pulled, pushed, cursor: delta.cursor, rejected, conflicts };
}

/**
 * The roster to publish (Part III §4).
 *
 * Carried forward from the manifest last verified. Four things can change it,
 * and only four:
 *
 *   1. **This device's pre-L7 entry** — published under a key derived from the
 *      VEK — is replaced by an entry for its own new key. It was approved under
 *      L6's rules, so it stays a root, now signed by the device itself.
 *   2. **This device, absent** — it joins. As the vault's very first device it
 *      is a root and signs its own approval; otherwise it joins *pending*, and
 *      stays that way until an approved device compares six digits with it and
 *      signs it in. Joining pending costs nothing it could otherwise do: it holds
 *      the vault key and can read the vault. What it cannot do is ask a guardian
 *      for anything, because guardians check approval.
 *   3. **Approvals this device signed.**
 *   4. **Revocations this device decided on.**
 *
 * Nothing is ever deleted: a device that leaves is revoked, visibly, because a
 * silent removal is exactly the move an attacker would make.
 */
function rosterFor(ops: IntegrityOps, platform: string, head: Head | null, edits: integrity.RosterEdits): DeviceRecord[] {
  const now = Date.now();
  const devices = (head?.devices ?? []).map((d) => ({ ...d }));

  // 1. Replace this device's pre-L7 entry.
  const legacyAt = ops.me.legacyPub ? devices.findIndex((d) => d.pubkey === ops.me.legacyPub) : -1;
  if (legacyAt >= 0 && !devices.some((d) => d.pubkey === ops.me.signPub)) {
    const old = devices[legacyAt]!;
    devices[legacyAt] = selfRoot(ops, platform, old.revokedAt === 0 ? now : old.approvedAt, old.revokedAt);
  }

  // 2. Join, if absent.
  if (!devices.some((d) => d.pubkey === ops.me.signPub)) {
    const first = devices.filter((d) => d.revokedAt === 0).length === 0;
    devices.push(
      first
        ? selfRoot(ops, platform, now, 0)
        : {
            pubkey: ops.me.signPub,
            platform,
            approvedAt: now,
            revokedAt: 0,
            role: integrity.ROLE_DEVICE,
            dhPub: ops.me.dhPub,
            approvedBy: ZERO_KEY,
            approvalSig: "",
            nameEnc: ops.me.nameEnc,
          },
    );
  }

  // Keep this device's own name current.
  const mine = devices.find((d) => d.pubkey === ops.me.signPub);
  // Compared as plaintext: the name is sealed afresh (new nonce) on every sync,
  // so comparing ciphertexts would call every sync a change worth publishing.
  if (mine && ops.me.nameEnc && (!mine.nameEnc || ops.openName(mine.nameEnc) !== ops.me.name)) mine.nameEnc = ops.me.nameEnc;

  // 3. Approvals and guardian additions this device signed.
  for (const u of edits.upserts) {
    const i = devices.findIndex((d) => d.pubkey === u.pubkey);
    if (i >= 0) {
      // An approval signs keys and a role, not a name. The device named itself
      // when it joined; the approver may not have seen that name yet, and must
      // not replace it with a blank or with the enrolment's generic platform.
      const prev = devices[i]!;
      devices[i] = { ...prev, ...u, platform: prev.platform || u.platform, nameEnc: u.nameEnc || prev.nameEnc };
    } else devices.push({ ...u });
  }

  // 4. Revocations. Timestamped once; a revocation is never undone by a sync.
  for (const pk of edits.revoke) {
    const d = devices.find((x) => x.pubkey === pk);
    if (d && d.revokedAt === 0) d.revokedAt = now;
  }

  return devices;
}

function selfRoot(ops: IntegrityOps, platform: string, approvedAt: number, revokedAt: number): DeviceRecord {
  return {
    pubkey: ops.me.signPub,
    platform,
    approvedAt,
    revokedAt,
    role: integrity.ROLE_DEVICE,
    dhPub: ops.me.dhPub,
    approvedBy: ops.me.signPub,
    approvalSig: ops.selfApproval(integrity.ROLE_DEVICE, approvedAt),
    nameEnc: ops.me.nameEnc,
  };
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/**
 * Publish this device's head attestation and check it against the others
 * (Part IV §4).
 *
 * A fork is the server's last remaining move once V1–V11 hold, and it is only
 * visible by comparing notes between devices. With one device enrolled there is
 * nobody to compare with, and the UI says so rather than implying a check it
 * cannot make.
 */
async function attest(ops: IntegrityOps, counter: number, envelopeHash: string): Promise<void> {
  const at = Date.now();
  // Signed with this device's own key. At L6 it was a VEK-derived key any device
  // could have produced; an attestation now says which device actually saw what.
  const pubkey = ops.me.signPub;
  const signature = ops.signAttestation(counter, envelopeHash, at);
  let ours = { pubkey, counter, envelopeHash, attestedAt: at, signature };

  // A device attests each counter once; the server refuses a second statement
  // for a counter it already holds from this device. That is the normal case
  // for a sync that changed nothing, and the statement already there is the one
  // to check the others against.
  let alreadyAttested = false;
  try {
    await endpoints.putAttestation(
      b64.encode(hexToBytes(pubkey)),
      counter,
      b64.encode(hexToBytes(envelopeHash)),
      at,
      b64.encode(hexToBytes(signature)),
    );
  } catch (e) {
    if (!(e instanceof ApiError) || e.status !== 409) throw e;
    alreadyAttested = true;
  }

  const { attestations } = await endpoints.getAttestations();
  // Each of these costs an Ed25519 verification, and the comparison that follows
  // is quadratic. The server decides how many rows to return, so the client caps
  // it rather than trusting the number to be the number of real devices. A vault
  // with more than this many devices is a different problem.
  const all = attestations.slice(0, MAX_ATTESTATIONS).map((a) => ({
    pubkey: bytesToHex(b64.decode(a.pubkey)),
    counter: a.counter,
    envelopeHash: bytesToHex(b64.decode(a.envelopeHash)),
    attestedAt: a.attestedAt,
    signature: bytesToHex(b64.decode(a.signature)),
  }));

  const echoed = all.find((a) => a.pubkey === pubkey) ?? null;
  const others = all.filter((a) => a.pubkey !== pubkey);
  // Only an echo of exactly this head stands in for the statement just refused;
  // its signature is verified by the core like any other. Anything else — an
  // echo of a later counter than the head we verified, or none at all — is left
  // to fail the F3 comparison below, because that is what it is.
  if (alreadyAttested && echoed && echoed.counter === counter && echoed.envelopeHash === envelopeHash) {
    ours = echoed;
  }
  try {
    ops.checkFork(ours, echoed, others);
  } catch (e) {
    const message = e instanceof Error ? e.message : String(e);
    const check = checkName(message);
    if (check === null) throw e;
    await integrity.recordIncident(check, message);
    throw new IntegrityError(check, message);
  }
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}
