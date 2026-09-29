// Persistence, with a fallback.
//
// The vault is a cryptographic core that needs no database. Storage only decides
// whether your data is still here tomorrow — so a browser that refuses to store
// anything must not stop the vault from opening.
//
// Two backends behind one interface:
//
//   indexeddb — the normal path; survives reloads and restarts
//   memory    — automatic fallback; the vault works, nothing is kept
//
// The backend is chosen once, on first use, by trying IndexedDB and falling back
// if it will not open. Callers never branch on which one they got; they ask
// `backendStatus()` if they need to tell the user.
//
// Everything written here is either the vault header (public by design: salt,
// KDF parameters, and the wrapped VEK) or an encrypted record envelope. No
// plaintext is ever stored.

const DB_NAME = "sns_vault";
const DB_VERSION = 2;
const META = "meta";
const RECORDS = "records";
const FILES = "files";
const CHUNKS = "chunks";
const HEADER_KEY = "header";
const BACKOFF_KEY = "unlock_backoff";
const SYNC_PREFIX = "sync:";

export type BackendKind = "indexeddb" | "memory";

export interface BackendStatus {
  kind: BackendKind;
  /** Why IndexedDB was not used, when it was not. */
  reason: string | null;
}

interface Backend {
  kind: BackendKind;
  get(store: string, key: string): Promise<unknown>;
  put(store: string, key: string, value: unknown): Promise<void>;
  del(store: string, key: string): Promise<void>;
  entries(store: string): Promise<Array<[string, unknown]>>;
  delPrefix(store: string, prefix: string): Promise<void>;
  clear(): Promise<void>;
}

// ------------------------------------------------------------------ memory

function memoryBackend(): Backend {
  const stores = new Map<string, Map<string, unknown>>();
  const s = (name: string) => {
    let m = stores.get(name);
    if (!m) {
      m = new Map();
      stores.set(name, m);
    }
    return m;
  };
  return {
    kind: "memory",
    async get(store, key) {
      return s(store).get(key);
    },
    async put(store, key, value) {
      s(store).set(key, value);
    },
    async del(store, key) {
      s(store).delete(key);
    },
    async entries(store) {
      return [...s(store).entries()];
    },
    async delPrefix(store, prefix) {
      for (const k of [...s(store).keys()]) if (k.startsWith(prefix)) s(store).delete(k);
    },
    async clear() {
      stores.clear();
    },
  };
}

// ---------------------------------------------------------------- indexeddb

function req<T>(r: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error ?? new Error("IndexedDB request failed"));
  });
}

function done(tx: IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error("IndexedDB transaction failed"));
    tx.onabort = () => reject(tx.error ?? new Error("IndexedDB transaction aborted"));
  });
}

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    let open: IDBOpenDBRequest;
    try {
      open = indexedDB.open(DB_NAME, DB_VERSION);
    } catch (e) {
      reject(e);
      return;
    }
    open.onupgradeneeded = () => {
      const d = open.result;
      for (const name of [META, RECORDS, FILES, CHUNKS]) {
        if (!d.objectStoreNames.contains(name)) d.createObjectStore(name);
      }
    };
    open.onsuccess = () => {
      open.result.onversionchange = () => {
        open.result.close();
        backend = null; // another tab upgraded the schema; re-select on next use
      };
      resolve(open.result);
    };
    open.onerror = () => reject(open.error ?? new Error("cannot open IndexedDB"));
    open.onblocked = () => reject(new Error("another tab has an older version of this vault open"));
    // A browser that neither succeeds nor errors must not hang the app forever.
    setTimeout(() => reject(new Error("timed out opening IndexedDB")), 8_000);
  });
}

function idbBackend(db: IDBDatabase): Backend {
  return {
    kind: "indexeddb",
    async get(store, key) {
      const tx = db.transaction(store, "readonly");
      return req(tx.objectStore(store).get(key));
    },
    async put(store, key, value) {
      const tx = db.transaction(store, "readwrite");
      tx.objectStore(store).put(value, key);
      await done(tx);
    },
    async del(store, key) {
      const tx = db.transaction(store, "readwrite");
      tx.objectStore(store).delete(key);
      await done(tx);
    },
    async entries(store) {
      const tx = db.transaction(store, "readonly");
      const os = tx.objectStore(store);
      const [keys, values] = await Promise.all([req(os.getAllKeys()), req(os.getAll())]);
      const out: Array<[string, unknown]> = [];
      keys.forEach((k, i) => {
        if (typeof k === "string") out.push([k, values[i]]);
      });
      return out;
    },
    async delPrefix(store, prefix) {
      const tx = db.transaction(store, "readwrite");
      tx.objectStore(store).delete(IDBKeyRange.bound(prefix, `${prefix}￿`));
      await done(tx);
    },
    async clear() {
      const tx = db.transaction([META, RECORDS, FILES, CHUNKS], "readwrite");
      for (const name of [META, RECORDS, FILES, CHUNKS]) tx.objectStore(name).clear();
      await done(tx);
    },
  };
}

// ------------------------------------------------------------------ selection

let backend: Backend | null = null;
let selecting: Promise<Backend> | null = null;
let status: BackendStatus = { kind: "indexeddb", reason: null };

function describe(e: unknown): string {
  if (e instanceof DOMException) return `${e.name}: ${e.message}`;
  return e instanceof Error ? e.message : String(e);
}

async function be(): Promise<Backend> {
  if (backend) return backend;
  selecting ??= (async () => {
    try {
      const db = await openDb();
      backend = idbBackend(db);
      status = { kind: "indexeddb", reason: null };
    } catch (e) {
      // The vault still opens. It just will not remember anything.
      backend = memoryBackend();
      status = { kind: "memory", reason: describe(e) };
    }
    selecting = null;
    return backend;
  })();
  return selecting;
}

/** Which backend is in use, and why, if it is not the normal one. */
export async function backendStatus(): Promise<BackendStatus> {
  await be();
  return status;
}

export async function isPersistent(): Promise<boolean> {
  return (await be()).kind === "indexeddb";
}

/**
 * Try IndexedDB again — after the user has fixed a browser setting, or after
 * deleting a damaged database. Returns the backend now in use.
 */
export async function retryPersistent(): Promise<BackendStatus> {
  backend = null;
  selecting = null;
  await be();
  return status;
}

/**
 * Delete the stored vault outright. Works even when the database is too damaged
 * to open, which is exactly when it is needed.
 */
export async function forceDelete(): Promise<void> {
  backend = null;
  selecting = null;
  await new Promise<void>((resolve) => {
    let settled = false;
    const finish = () => {
      if (!settled) {
        settled = true;
        resolve();
      }
    };
    try {
      const del = indexedDB.deleteDatabase(DB_NAME);
      del.onsuccess = finish;
      del.onerror = finish;
      del.onblocked = finish;
    } catch {
      finish();
    }
    setTimeout(finish, 5_000);
  });
}

// ------------------------------------------------------------------ vault data

const asBytes = (v: unknown): Uint8Array | undefined => (v instanceof Uint8Array ? v : undefined);

export async function getHeader(): Promise<Uint8Array | undefined> {
  return asBytes(await (await be()).get(META, HEADER_KEY));
}

export async function putHeader(bytes: Uint8Array): Promise<void> {
  await (await be()).put(META, HEADER_KEY, bytes);
}

export async function getBackoff(): Promise<{ failures: number; penaltyMsRemaining: number } | undefined> {
  const v = await (await be()).get(META, BACKOFF_KEY);
  if (!v || typeof v !== "object") return undefined;
  const o = v as Record<string, unknown>;
  return {
    failures: typeof o.failures === "number" && o.failures >= 0 ? o.failures : 0,
    penaltyMsRemaining:
      typeof o.penaltyMsRemaining === "number" && o.penaltyMsRemaining >= 0 ? o.penaltyMsRemaining : 0,
  };
}

export async function putBackoff(state: { failures: number; penaltyMsRemaining: number }): Promise<void> {
  await (await be()).put(META, BACKOFF_KEY, { ...state });
}

export async function allRecords(): Promise<Array<[string, Uint8Array]>> {
  const rows = await (await be()).entries(RECORDS);
  return rows.filter((r): r is [string, Uint8Array] => r[1] instanceof Uint8Array);
}

/**
 * Keys written by builds before object ids were spelled as canonical UUIDs.
 *
 * Those builds used the bare 32-hex spelling. A vault created under one of them
 * must still open, so a miss is retried against the old key and, when it hits,
 * the value is moved to the canonical one — a migration that costs one extra
 * lookup exactly once per object, and nothing at all afterwards.
 */
function legacyKey(id: string): string | null {
  return id.includes("-") ? id.replace(/-/g, "") : null;
}

export async function getRecord(id: string): Promise<Uint8Array | undefined> {
  const b = await be();
  const hit = asBytes(await b.get(RECORDS, id));
  if (hit) return hit;

  const old = legacyKey(id);
  if (!old) return undefined;
  const moved = asBytes(await b.get(RECORDS, old));
  if (!moved) return undefined;
  await b.put(RECORDS, id, moved);
  await b.del(RECORDS, old);
  return moved;
}

export async function putRecord(id: string, envelope: Uint8Array): Promise<void> {
  const b = await be();
  await b.put(RECORDS, id, envelope);
  // One object, one key. Writing the canonical spelling retires the old one, so
  // a record cannot end up stored twice under two names.
  const old = legacyKey(id);
  if (old) await b.del(RECORDS, old);
}

/**
 * The canonical spelling of an object id.
 *
 * Ids held in older local state — the pending-sync lists especially — are the
 * bare 32-hex form. What goes on the wire must be canonical, because the server
 * stores it in a `uuid` column and would hand back a different spelling than it
 * was given.
 */
export function canonicalObjectId(id: string): string {
  if (id.includes("-") || !/^[0-9a-f]{32}$/.test(id)) return id;
  return `${id.slice(0, 8)}-${id.slice(8, 12)}-${id.slice(12, 16)}-${id.slice(16, 20)}-${id.slice(20)}`;
}

export async function deleteRecord(id: string): Promise<void> {
  await (await be()).del(RECORDS, id);
}

// ------------------------------------------------------------------ documents

/** Chunk keys sort in index order, so a listing returns them sequentially. */
function chunkKey(fileId: string, index: number): string {
  return `${fileId}:${String(index).padStart(6, "0")}`;
}

export async function allFiles(): Promise<Array<[string, Uint8Array]>> {
  const rows = await (await be()).entries(FILES);
  return rows.filter((r): r is [string, Uint8Array] => r[1] instanceof Uint8Array);
}

export async function getFileHeader(fileId: string): Promise<Uint8Array | undefined> {
  const b = await be();
  const hit = asBytes(await b.get(FILES, fileId));
  if (hit) return hit;

  const old = legacyKey(fileId);
  if (!old) return undefined;
  const moved = asBytes(await b.get(FILES, old));
  if (!moved) return undefined;
  await b.put(FILES, fileId, moved);
  await b.del(FILES, old);
  return moved;
}

export async function putFileHeader(fileId: string, header: Uint8Array): Promise<void> {
  await (await be()).put(FILES, fileId, header);
}

export async function putChunk(fileId: string, index: number, ciphertext: Uint8Array): Promise<void> {
  await (await be()).put(CHUNKS, chunkKey(fileId, index), ciphertext);
}

export async function getChunk(fileId: string, index: number): Promise<Uint8Array | undefined> {
  const b = await be();
  const hit = asBytes(await b.get(CHUNKS, chunkKey(fileId, index)));
  if (hit) return hit;

  const old = legacyKey(fileId);
  if (!old) return undefined;
  const moved = asBytes(await b.get(CHUNKS, chunkKey(old, index)));
  if (!moved) return undefined;
  await b.put(CHUNKS, chunkKey(fileId, index), moved);
  await b.del(CHUNKS, chunkKey(old, index));
  return moved;
}

export async function deleteFile(fileId: string, chunkCount: number): Promise<void> {
  const b = await be();
  for (let i = 0; i < chunkCount; i++) await b.del(CHUNKS, chunkKey(fileId, i));
  // Sweep any strays beyond the expected count (an interrupted upload).
  await b.delPrefix(CHUNKS, `${fileId}:`);
  await b.del(FILES, fileId);
}

export async function purgeOrphanChunks(fileId: string): Promise<void> {
  await (await be()).delPrefix(CHUNKS, `${fileId}:`);
}

// ------------------------------------------------------------------ sync state

export async function getSyncNumber(key: string): Promise<number | undefined> {
  const v = await (await be()).get(META, SYNC_PREFIX + key);
  return typeof v === "number" ? v : undefined;
}

export async function putSyncNumber(key: string, value: number): Promise<void> {
  await (await be()).put(META, SYNC_PREFIX + key, value);
}

export async function getSyncList(key: string): Promise<string[] | undefined> {
  const v = await (await be()).get(META, SYNC_PREFIX + key);
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : undefined;
}

export async function putSyncList(key: string, value: string[]): Promise<void> {
  await (await be()).put(META, SYNC_PREFIX + key, value);
}

// ------------------------------------------------------------------ housekeeping

export async function storageEstimate(): Promise<{ usageBytes: number; quotaBytes: number } | null> {
  try {
    const e = await navigator.storage.estimate();
    return { usageBytes: e.usage ?? 0, quotaBytes: e.quota ?? 0 };
  } catch {
    return null;
  }
}

/** Erase everything this vault holds, in whichever backend is in use. */
export async function wipe(): Promise<void> {
  const b = await be();
  await b.clear();
  if (b.kind === "indexeddb") await forceDelete();
  backend = null;
  selecting = null;
}
