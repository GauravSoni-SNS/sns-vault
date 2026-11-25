// Shared vaults inside the vault worker (docs/ORGANIZATIONS_PLAN.md, layer 2).
//
// The core holds the keys and the decrypted items (VaultHandle.shared*); this
// keeps them in step with the server and carries out the steps that touch both:
// creating a shared vault, granting access, taking it away (with the key change
// that must follow), saving and removing items.
//
// Shared items are written to the server straight away — there is no offline
// queue for them yet — so saving one needs a connection.

import type { VaultHandle } from "../core-pkg/sns_vault_core.js";
import { VaultHandle as Core } from "../core-pkg/sns_vault_core.js";
import { api } from "./api";

export interface SharedInfo {
  id: string;
  name: string;
  orgId: string;
  orgName: string;
  canManage: boolean;
  /** Someone lost access and the key has not been changed since. */
  rotationDue: boolean;
  count: number;
}

export interface SharedPerson {
  userId: string;
  email: string | null;
  /** Their sharing key's fingerprint, to compare in person; null if they have not opened their vault since sharing came. */
  fingerprint: string | null;
}

interface ServerShared {
  id: string;
  orgId: string;
  orgName: string;
  nameSealed: string;
  nameGeneration: number;
  keyGeneration: number;
  rotationDue: boolean;
  canManage: boolean;
  seq: number;
  grants: Array<{ generation: number; grant: string }>;
}

interface ServerItem {
  id: string;
  revision: number;
  keyGeneration: number;
  envelope: string;
  isTombstone: boolean;
}

const b64 = {
  encode: (bytes: Uint8Array) => {
    let s = "";
    for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    return btoa(s);
  },
  decode: (text: string) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0)),
};

const meta = new Map<string, Omit<SharedInfo, "count">>();
const seqs = new Map<string, number>();
let publishedFor: string | null = null;

/** The vault locked: forget everything (the core wipes its own part). */
export function reset(): void {
  meta.clear();
  seqs.clear();
  publishedFor = null;
}

/** Publish this person's sharing public key once per session, so others can grant to it. */
async function publishKey(v: VaultHandle): Promise<void> {
  const key = b64.encode(v.sharingPublicKey());
  if (publishedFor === key) return;
  await api.put("/sharing-key", { publicKey: key });
  publishedFor = key;
}

/** Bring every shared vault this person can open up to date. */
export async function refresh(v: VaultHandle): Promise<boolean> {
  await publishKey(v);
  const { shared } = await api.get<{ shared: ServerShared[] }>("/shared");
  let changed = false;
  const seen = new Set<string>();
  for (const s of shared) {
    seen.add(s.id);
    for (const g of s.grants) {
      try {
        v.sharedLoadKey(s.id, g.generation, b64.decode(g.grant));
      } catch {
        /* a grant this person cannot open: shown as an empty shared vault, never trusted */
      }
    }
    let name = "Shared vault";
    try {
      name = v.sharedOpenName(s.id, s.nameGeneration, b64.decode(s.nameSealed));
    } catch {
      /* keep the placeholder */
    }
    const before = meta.get(s.id);
    meta.set(s.id, { id: s.id, name, orgId: s.orgId, orgName: s.orgName, canManage: s.canManage, rotationDue: s.rotationDue });
    if (!before || before.name !== name) changed = true;
    if ((seqs.get(s.id) ?? 0) < s.seq) changed = (await pullItems(v, s.id)) || changed;
  }
  for (const id of [...meta.keys()]) {
    if (seen.has(id)) continue;
    // Access ended or the shared vault was deleted: drop its keys and items here too.
    meta.delete(id);
    seqs.delete(id);
    try {
      v.sharedForget(id);
    } catch {
      /* nothing held */
    }
    changed = true;
  }
  return changed;
}

async function pullItems(v: VaultHandle, sharedId: string): Promise<boolean> {
  const since = seqs.get(sharedId) ?? 0;
  const r = await api.get<{ seq: number; items: ServerItem[] }>(`/shared/${sharedId}/items?since=${since}`);
  for (const it of r.items) {
    if (it.isTombstone) {
      try {
        v.sharedRemove(sharedId, it.id);
      } catch {
        /* not held here */
      }
      continue;
    }
    try {
      v.sharedLoadItem(sharedId, it.id, it.revision, it.keyGeneration, b64.decode(it.envelope));
    } catch {
      /* fails to open under the expected place and revision: never shown */
    }
  }
  seqs.set(sharedId, r.seq);
  return r.items.length > 0;
}

export function list(v: VaultHandle): SharedInfo[] {
  return [...meta.values()].map((m) => {
    let count = 0;
    try {
      count = (v.sharedSearch(m.id, "") as unknown[]).length;
    } catch {
      /* key not held */
    }
    return { ...m, count };
  });
}

function info(sharedId: string) {
  const m = meta.get(sharedId);
  if (!m) throw new Error("not found");
  return m;
}

export async function create(v: VaultHandle, orgId: string, name: string): Promise<string> {
  await publishKey(v);
  const c = v.sharedCreate(name, Date.now());
  try {
    await api.post(`/orgs/${orgId}/shared`, { id: c.id, nameSealed: b64.encode(c.name), grant: b64.encode(c.grant) });
  } catch (e) {
    v.sharedForget(c.id);
    throw e;
  }
  await refresh(v);
  return c.id;
}

async function pushItem(sharedId: string, item: { id: string; revision: number; keyGeneration: number; envelope: Uint8Array; isTombstone?: boolean }) {
  const r = await api.post<{ seq: number }>(`/shared/${sharedId}/items`, {
    items: [{ id: item.id, revision: item.revision, keyGeneration: item.keyGeneration, envelope: b64.encode(item.envelope), isTombstone: Boolean(item.isTombstone) }],
  });
  // Our own write is already held; reading it back would change nothing.
  const prev = seqs.get(sharedId) ?? 0;
  if (r.seq === prev + 1) seqs.set(sharedId, r.seq);
}

export async function save(v: VaultHandle, sharedId: string, id: string | undefined, input: unknown): Promise<{ id: string; revision: number }> {
  info(sharedId);
  const saved = v.sharedSave(sharedId, id, input, Date.now());
  const out = { id: saved.id, revision: saved.revision };
  await pushItem(sharedId, { id: saved.id, revision: saved.revision, keyGeneration: v.sharedGeneration(sharedId), envelope: saved.envelope });
  saved.free();
  return out;
}

export async function remove(v: VaultHandle, sharedId: string, id: string): Promise<void> {
  info(sharedId);
  const revision = v.sharedRemove(sharedId, id);
  await pushItem(sharedId, { id, revision, keyGeneration: v.sharedGeneration(sharedId), envelope: new Uint8Array(0), isTombstone: true });
}

/** Members of the organisation, with whether they already have access. */
export async function people(sharedId: string): Promise<{
  members: Array<{ userId: string; email: string | null; canManage: boolean; you: boolean }>;
  others: SharedPerson[];
  rotationDue: boolean;
}> {
  const m = info(sharedId);
  const [{ members, rotationDue }, { people: all }] = await Promise.all([
    api.get<{ members: Array<{ userId: string; email: string | null; canManage: boolean; you: boolean }>; rotationDue: boolean }>(`/shared/${sharedId}/members`),
    api.get<{ people: Array<{ userId: string; email: string | null; publicKey: string | null }> }>(`/orgs/${m.orgId}/sharing-keys`),
  ]);
  const inside = new Set(members.map((x) => x.userId));
  const others = all
    .filter((p) => !inside.has(p.userId))
    .map((p) => ({ userId: p.userId, email: p.email, fingerprint: p.publicKey ? Core.sharingFingerprint(b64.decode(p.publicKey)) : null }));
  return { members, others, rotationDue };
}

async function publicKeyOf(orgId: string, userId: string): Promise<Uint8Array> {
  const { people: all } = await api.get<{ people: Array<{ userId: string; publicKey: string | null }> }>(`/orgs/${orgId}/sharing-keys`);
  const p = all.find((x) => x.userId === userId);
  if (!p?.publicKey) throw new Error("they need to open SNS Vault once before you can share with them");
  return b64.decode(p.publicKey);
}

export async function grant(v: VaultHandle, sharedId: string, userId: string, canManage: boolean): Promise<void> {
  const m = info(sharedId);
  const key = await publicKeyOf(m.orgId, userId);
  const g = v.sharedGrant(sharedId, key);
  await api.post(`/shared/${sharedId}/members`, { userId, generation: v.sharedGeneration(sharedId), grant: b64.encode(g), canManage });
}

/**
 * Take someone's access away, then change the key at once, so nothing saved from
 * now on opens with the key they held.
 */
export async function revoke(v: VaultHandle, sharedId: string, userId: string): Promise<void> {
  await api.del(`/shared/${sharedId}/members/${userId}`);
  await rotate(v, sharedId);
}

/** New key generation: every item re-sealed, the key granted again to everyone who keeps access. */
export async function rotate(v: VaultHandle, sharedId: string): Promise<void> {
  const m = info(sharedId);
  // Everything current first: a re-seal must cover every item the server holds.
  await refresh(v);
  const { members } = await api.get<{ members: Array<{ userId: string; canManage: boolean; you: boolean }> }>(`/shared/${sharedId}/members`);
  const { people: all } = await api.get<{ people: Array<{ userId: string; publicKey: string | null }> }>(`/orgs/${m.orgId}/sharing-keys`);
  const keys = new Map(all.map((p) => [p.userId, p.publicKey]));
  const rotated = v.sharedRotate(sharedId);
  const grants: Array<{ userId: string; grant: string; canManage: boolean }> = [];
  for (const member of members) {
    if (member.you) {
      grants.push({ userId: member.userId, grant: b64.encode(rotated.grant), canManage: true });
      continue;
    }
    const k = keys.get(member.userId);
    if (!k) continue; // no sharing key on file: they get access back when re-added
    grants.push({ userId: member.userId, grant: b64.encode(v.sharedGrant(sharedId, b64.decode(k))), canManage: member.canManage });
  }
  try {
    await api.post(`/shared/${sharedId}/rotate`, {
      generation: rotated.generation,
      nameSealed: b64.encode(v.sharedSealName(sharedId, m.name)),
      grants,
      items: rotated.items.map((i) => ({ id: i.id, revision: i.revision, envelope: b64.encode(i.envelope) })),
    });
  } catch (e) {
    // The server kept the old key: so must this device, or everything it
    // saves next would be under a key nobody else holds. Start over from the server.
    v.sharedForget(sharedId);
    seqs.delete(sharedId);
    await refresh(v).catch(() => undefined);
    throw e;
  }
  seqs.delete(sharedId); // read everything back under the new key
  await refresh(v);
}

// ---------------------------------------------------------------- one list with personal items
//
// Where personal and shared logins appear together (the extension's fill card,
// popup and save prompt), a shared item is referred to as
// "shared:<shared vault id>:<item id>", so it can never be mistaken for a
// personal one, and each verb sends it to the right place.

const REF = /^shared:([0-9a-f-]{36}):([0-9a-f-]{36})$/;

export function ref(sharedId: string, itemId: string): string {
  return `shared:${sharedId}:${itemId}`;
}

export function parseRef(id: string): { sharedId: string; itemId: string } | null {
  const m = REF.exec(id);
  return m ? { sharedId: m[1]!, itemId: m[2]! } : null;
}

export interface SharedSummary {
  id: string;
  title: string;
  username: string;
  url: string;
  updatedAt: number;
  guarded: boolean;
  sharedName: string;
}

/** Every shared item this person can open, by reference, with its shared vault's name. */
export function allSummaries(v: VaultHandle, query = ""): SharedSummary[] {
  const out: SharedSummary[] = [];
  for (const m of meta.values()) {
    let items: Array<{ id: string; title: string; username: string; url: string; updatedAt: number }> = [];
    try {
      items = v.sharedSearch(m.id, query) as typeof items;
    } catch {
      continue;
    }
    for (const s of items) out.push({ ...s, id: ref(m.id, s.id), guarded: false, sharedName: m.name });
  }
  return out;
}

export async function destroy(sharedId: string): Promise<void> {
  await api.del(`/shared/${sharedId}`);
}
