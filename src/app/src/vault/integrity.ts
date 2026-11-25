// Client-side integrity state (Part IV §3, §4).
//
// Two things live here that must NOT live in the synced vault database:
//
//   * the last manifest head this device accepted, and
//   * this device's identity.
//
// If the head were stored alongside the records, a server that can roll back the
// records could roll back the yardstick they are measured against, and every
// check in the core would be comparing the lie to itself. So it goes in a
// separate IndexedDB database that sync never reads and never writes.
//
// **The honest limit of that.** The specification says OS secure storage. A
// browser has no such thing. A separate database is out of the *server's* reach,
// which is the adversary this level is about, but it is not out of reach of
// anything running on this machine, and clearing site data wipes it. When it is
// gone the next manifest is first contact again — trust on first use — and the
// app says so rather than pretending the chain was never broken.

const DB_NAME = "sns_vault_integrity";
const DB_VERSION = 1;
const STORE = "state";

const KEY_HEAD = "head";
const KEY_DEVICE = "device";
const KEY_INCIDENTS = "incidents";
const KEY_LEAVES = "synced_leaves";
const KEY_EDITS = "roster_edits";
const KEY_GUARDIAN = "guardian";
const KEY_PRESENCE = "presence";

/** Roles, as the core numbers them. */
export const ROLE_DEVICE = 1;
export const ROLE_GUARDIAN = 2;

/**
 * One roster entry, exactly as the signed manifest carries it. Keys and
 * signatures are hex. Carried verbatim so a republished roster is faithful —
 * dropping a field here would silently strip an approval signature.
 */
export interface DeviceRecord {
  pubkey: string;
  platform: string;
  approvedAt: number;
  /** 0 means active. */
  revokedAt: number;
  role?: number;
  dhPub?: string;
  /** All zeroes: joined, not yet approved. Own key: the vault's first device. */
  approvedBy?: string;
  approvalSig?: string;
  /** Display name, sealed under a VEK subkey. The server never reads it. */
  nameEnc?: string;
}

/**
 * Changes this device has made to the roster that have not been published yet:
 * approvals it signed, revocations it decided on. They are applied the next time
 * this device publishes a manifest, and cleared once that manifest is accepted.
 */
export interface RosterEdits {
  upserts: DeviceRecord[];
  revoke: string[];
}

export interface Head {
  counter: number;
  envelopeHash: string;
  /** The exact bytes, so an identical re-delivery is not mistaken for a replay. */
  envelope: number[];
  /** The roster as the verified manifest carried it. */
  devices: DeviceRecord[];
}

export interface DeviceIdentity {
  /**
   * Canonical UUID. At L6 it named a key derived from the VEK; it is kept so this
   * device can recognise its own pre-L7 roster entry and replace it.
   */
  id: string;
  platform: string;
  createdAt: number;
  /**
   * The device's own key seed (L7): 64 bytes, Ed25519 then X25519, generated on
   * this device. Stored here, never synced, never sent anywhere. Absent on a
   * device from before L7 until its first L7 unlock creates it.
   */
  seed?: number[];
  /** What the person called this device. Sealed before it enters the roster. */
  name?: string;
}

/** What a guardian-only device remembers about the vault it guards. */
export interface GuardianState {
  seed: number[];
  name: string;
  /** Set once paired and confirmed. */
  pairing?: {
    vaultId: string;
    /** The vault identity key, confirmed by the six-digit comparison. */
    identityPub: string;
    /** The device this guardian paired with. Every requester must chain to it. */
    anchor: string;
    pairedAt: number;
  };
  /** Newest manifest counter accepted, so an old roster cannot be replayed. */
  lastCounter: number;
  /** Request ids already seen — single use, enforced here too. */
  seen: string[];
  /** Arrival times of recent requests, for the burst lockout. */
  arrivals: number[];
  /** Approvals and denials, newest last. The guardian's own record. */
  log: Array<{ at: number; requestId: string; item: string; device: string; outcome: string }>;
  /** Set when the burst lockout tripped; cleared by the person, not by time. */
  lockedOutAt?: number;
}

/** One object as the last verified manifest committed to it. */
export interface LeafRecord {
  /** 1 = record, 2 = document. */
  kind: number;
  id: string;
  revision: number;
  isTombstone: boolean;
  contentHash: string;
}

/** A recorded integrity failure. Local, never synced, never sent anywhere. */
export interface Incident {
  at: number;
  check: string;
  detail: string;
}

let db: IDBDatabase | null = null;
let opening: Promise<IDBDatabase | null> | null = null;

/**
 * Integrity state has no in-memory fallback on purpose.
 *
 * Falling back to memory would mean the head resets on every reload, and a
 * device that forgets its head every time cannot detect a rollback at all. When
 * this storage is unavailable the caller is told, and the app says integrity
 * verification is degraded rather than quietly doing less than it claims.
 */
async function open(): Promise<IDBDatabase | null> {
  if (db) return db;
  opening ??= new Promise<IDBDatabase | null>((resolve) => {
    let req: IDBOpenDBRequest;
    try {
      req = indexedDB.open(DB_NAME, DB_VERSION);
    } catch {
      resolve(null);
      return;
    }
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains(STORE)) req.result.createObjectStore(STORE);
    };
    req.onsuccess = () => {
      db = req.result;
      resolve(db);
    };
    req.onerror = () => resolve(null);
    req.onblocked = () => resolve(null);
  }).finally(() => {
    opening = null;
  });
  return opening;
}

async function get<T>(key: string): Promise<T | undefined> {
  const handle = await open();
  if (!handle) return undefined;
  return new Promise((resolve) => {
    const req = handle.transaction(STORE, "readonly").objectStore(STORE).get(key);
    req.onsuccess = () => resolve(req.result as T | undefined);
    req.onerror = () => resolve(undefined);
  });
}

async function put(key: string, value: unknown): Promise<boolean> {
  const handle = await open();
  if (!handle) return false;
  return new Promise((resolve) => {
    const tx = handle.transaction(STORE, "readwrite");
    tx.objectStore(STORE).put(value, key);
    tx.oncomplete = () => resolve(true);
    tx.onerror = () => resolve(false);
    tx.onabort = () => resolve(false);
  });
}

/** True when the head can actually be remembered between sessions. */
export async function available(): Promise<boolean> {
  return (await open()) !== null;
}

export async function getHead(): Promise<Head | null> {
  return (await get<Head>(KEY_HEAD)) ?? null;
}

export async function setHead(head: Head): Promise<boolean> {
  return put(KEY_HEAD, head);
}

/**
 * This device's identity, created once.
 *
 * The id is only a name. The signing key behind it is derived from the VEK
 * inside the core, so this record is not secret and losing it costs nothing
 * except that the device appears as a new one in the roster.
 */
export async function deviceIdentity(): Promise<DeviceIdentity> {
  const existing = await get<DeviceIdentity>(KEY_DEVICE);
  if (existing?.id) return existing;

  const fresh: DeviceIdentity = {
    id: crypto.randomUUID(),
    platform: "web",
    createdAt: Date.now(),
  };
  await put(KEY_DEVICE, fresh);
  return fresh;
}

/**
 * The leaf set as of the last manifest this device verified.
 *
 * This is the yardstick. The next manifest is checked against this set plus
 * whatever the server says changed — which is exactly why it cannot live in the
 * synced database: a server able to roll back the objects could otherwise roll
 * back the record of what it previously admitted to holding.
 */
export async function syncedLeaves(): Promise<LeafRecord[]> {
  return (await get<LeafRecord[]>(KEY_LEAVES)) ?? [];
}

export async function setSyncedLeaves(leaves: LeafRecord[]): Promise<boolean> {
  return put(KEY_LEAVES, leaves);
}

export async function setDeviceIdentity(d: DeviceIdentity): Promise<boolean> {
  return put(KEY_DEVICE, d);
}

export async function rosterEdits(): Promise<RosterEdits> {
  return (await get<RosterEdits>(KEY_EDITS)) ?? { upserts: [], revoke: [] };
}

export async function setRosterEdits(e: RosterEdits): Promise<boolean> {
  return put(KEY_EDITS, e);
}

export async function guardianState(): Promise<GuardianState | null> {
  return (await get<GuardianState>(KEY_GUARDIAN)) ?? null;
}

export async function setGuardianState(g: GuardianState): Promise<boolean> {
  return put(KEY_GUARDIAN, g);
}

export async function presenceAt(): Promise<number> {
  return (await get<number>(KEY_PRESENCE)) ?? 0;
}

export async function setPresenceAt(t: number): Promise<boolean> {
  return put(KEY_PRESENCE, t);
}

export async function incidents(): Promise<Incident[]> {
  return (await get<Incident[]>(KEY_INCIDENTS)) ?? [];
}

/**
 * Record an integrity failure locally (Part IV §3, step 3).
 *
 * Kept even if it cannot be persisted — the caller still shows it — but persisted
 * where possible so the evidence survives a reload. Capped so a server that can
 * make verification fail repeatedly cannot fill the disk with the evidence of it.
 */
export async function recordIncident(check: string, detail: string): Promise<Incident> {
  const incident: Incident = { at: Date.now(), check, detail };
  const all = [...(await incidents()), incident].slice(-50);
  await put(KEY_INCIDENTS, all);
  return incident;
}

export async function clearIncidents(): Promise<void> {
  await put(KEY_INCIDENTS, []);
}

/**
 * Forget everything this device remembered about its online copy — the last
 * verified manifest, the leaf set, pending roster edits and past incidents —
 * so the vault can start a new online copy under a new account. Only ever on
 * the person's explicit, passphrase-confirmed request: forgetting the head is
 * forgetting what rollback protection compares against.
 */
export async function forgetOnlineCopy(): Promise<void> {
  for (const key of [KEY_HEAD, KEY_LEAVES, KEY_EDITS]) await put(key, undefined);
  await put(KEY_INCIDENTS, []);
}

// ---------------------------------------------- reopening after a page refresh
//
// The vault key sealed under one browser tab's resume key (core: seal_resume).
// Useless without that key, which lives only in the tab's own sessionStorage
// (vault/resume.ts) and dies with the tab. Removed on every lock except the
// page itself going away, which is what a refresh is.

// One slot per tab (found 2026-10-15: a single shared slot meant a second tab
// unlocking broke the first tab's refresh, and its failed refresh then wiped
// the second's). A slot whose tab is gone is useless without that tab's key;
// slots older than a day are dropped anyway.
const KEY_RESUME = "resume_slots";
const SLOT_MAX_AGE_MS = 24 * 60 * 60 * 1000;
type Slots = Record<string, { blob: number[]; at: number }>;

async function slots(): Promise<Slots> {
  const all = (await get<Slots>(KEY_RESUME)) ?? {};
  const now = Date.now();
  for (const [id, s] of Object.entries(all)) if (!s || now - s.at > SLOT_MAX_AGE_MS) delete all[id];
  return all;
}

export async function getResume(slot: string): Promise<number[] | null> {
  return (await slots())[slot]?.blob ?? null;
}

export async function setResume(slot: string, blob: number[]): Promise<boolean> {
  const all = await slots();
  all[slot] = { blob, at: Date.now() };
  return put(KEY_RESUME, all);
}

export async function forgetResume(slot: string): Promise<void> {
  const all = await slots();
  delete all[slot];
  await put(KEY_RESUME, all);
}

/** Only for the wipe path; integrity state is not user data but it is device state. */
export async function wipe(): Promise<void> {
  const handle = await open();
  if (!handle) return;
  await new Promise<void>((resolve) => {
    const tx = handle.transaction(STORE, "readwrite");
    tx.objectStore(STORE).clear();
    tx.oncomplete = () => resolve();
    tx.onerror = () => resolve();
    tx.onabort = () => resolve();
  });
}

// ------------------------------------------------------- sealed local settings
//
// Small per-device settings that must not be readable or swappable on disk —
// how this device confirms it is you. The value stored here is already sealed
// by the core (Session::seal_local_setting); this is only where it is kept.

const SETTING_PREFIX = "setting:";

export async function localSetting(name: string): Promise<string | null> {
  return (await get<string>(SETTING_PREFIX + name)) ?? null;
}

export async function setLocalSetting(name: string, sealedHex: string | null): Promise<boolean> {
  return put(SETTING_PREFIX + name, sealedHex);
}
