// Devices, guardians and the guardian relay — the worker side (Part III §4, Part IX).
//
// Runs inside the vault worker. Every private key used here — this device's
// identity, a guardian's key, the ephemeral session key a reveal waits on —
// lives in the WASM core as a handle and never reaches the page.
//
// Two kinds of browser run this code:
//
//   * A **vault device** holds the vault. It asks guardians to open guarded
//     items, approves new devices, and pairs guardians.
//   * A **guardian** holds no vault and never will. It holds one key pair, waits
//     for requests, shows a person exactly what is being asked for, and answers.
//     It is a separate device on purpose: Tier B's whole claim is that malware
//     on the vault device cannot open a guarded item, which is only true if the
//     second factor is somewhere that malware is not.

import {
  DeviceHandle,
  type VaultHandle,
  computeSas,
  fingerprintOf,
  guardianCheck,
  sealTo,
  verifySignature,
} from "../core-pkg/sns_vault_core.js";
import { ApiError, endpoints } from "./api";
import * as integrity from "./integrity";
import type { DeviceRecord } from "./integrity";
import * as store from "./storage";
import * as sync from "./sync";

// ------------------------------------------------------------------ encoding

const enc = new TextEncoder();
const dec = new TextDecoder();

const b64 = {
  encode: (bytes: Uint8Array) => {
    let s = "";
    for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    return btoa(s);
  },
  decode: (text: string) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0)),
};

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += b.toString(16).padStart(2, "0");
  return s;
}

function randomHex(n: number): string {
  return bytesToHex(crypto.getRandomValues(new Uint8Array(n)));
}

/** A guardian's id: the first 16 bytes of its fingerprint, as the core defines it. */
function guardianIdOf(signPub: string, dhPub: string): string {
  return fingerprintOf(signPub, dhPub).slice(0, 32);
}

const ZERO_KEY = "0".repeat(64);

// Relay message domains and contexts. The context binds each sealed blob to its
// request id, so a relay that swaps two blobs makes both fail to open.
const REQ_DOMAIN = "SNSV-GREQ";
const RESP_DOMAIN = "SNSV-GRESP";
const reqContext = (id: string) => `${REQ_DOMAIN}/${id}`;
const respContext = (id: string) => `${RESP_DOMAIN}/${id}`;

/** How long a request lives, on both ends. The server enforces it too. */
const REQUEST_TTL_MS = 60_000;
/** Requests older than this — or from further in the future — are refused. */
const CLOCK_SKEW_MS = 30_000;
/** Part IX §3: more than five requests in a minute trips the lockout. */
const BURST_LIMIT = 5;
const BURST_WINDOW_MS = 60_000;

// ============================================================ THIS DEVICE

let deviceCache: { handle: DeviceHandle; identity: integrity.DeviceIdentity } | null = null;

/**
 * This device's identity keys, created on first use and kept on this device.
 *
 * A device from before L7 has an identity record with no seed; it gains one
 * here. Its old roster entry, published under a key derived from the VEK, is
 * recognised by `legacyPub` and replaced on its next sync.
 */
export async function myDevice(): Promise<{ handle: DeviceHandle; identity: integrity.DeviceIdentity }> {
  if (deviceCache) return deviceCache;
  const identity = await integrity.deviceIdentity();
  let handle: DeviceHandle;
  if (identity.seed && identity.seed.length === 64) {
    handle = DeviceHandle.load(Uint8Array.from(identity.seed));
  } else {
    handle = DeviceHandle.generate();
    identity.seed = [...handle.exportSeed()];
    await integrity.setDeviceIdentity(identity);
  }
  deviceCache = { handle, identity };
  return deviceCache;
}

export function forgetDevice(): void {
  deviceCache?.handle.free();
  deviceCache = null;
}

export async function setDeviceName(name: string): Promise<void> {
  const d = await myDevice();
  d.identity.name = name.trim().slice(0, 60);
  await integrity.setDeviceIdentity(d.identity);
}

/** What sync needs to publish and verify manifests as this device. */
export async function integrityIdentity(v: VaultHandle): Promise<{
  me: sync.IntegrityOps["me"];
  selfApproval: sync.IntegrityOps["selfApproval"];
  signAttestation: sync.IntegrityOps["signAttestation"];
}> {
  const d = await myDevice();
  const vaultId = v.vaultId();
  const name = d.identity.name || defaultDeviceName();
  return {
    me: {
      signPub: d.handle.signPublic(),
      dhPub: d.handle.dhPublic(),
      legacyPub: v.legacyDevicePublic(d.identity.id),
      name,
      nameEnc: v.sealDeviceName(name),
    },
    selfApproval: (role, approvedAt) =>
      d.handle.signApproval(vaultId, d.handle.signPublic(), d.handle.dhPublic(), role, approvedAt),
    signAttestation: (counter, hash, at) => d.handle.signAttestation(counter, hash, at),
  };
}

export function defaultDeviceName(): string {
  const ua = self.navigator.userAgent;
  const os = /Windows/.test(ua) ? "Windows" : /Mac OS/.test(ua) ? "Mac" : /Android/.test(ua) ? "Android" : /iPhone|iPad/.test(ua) ? "iOS" : /Linux/.test(ua) ? "Linux" : "this computer";
  const browser = /Edg\//.test(ua) ? "Edge" : /Chrome\//.test(ua) ? "Chrome" : /Firefox\//.test(ua) ? "Firefox" : /Safari\//.test(ua) ? "Safari" : "a browser";
  return `${browser} on ${os}`;
}

// ------------------------------------------------------------ the roster

export interface RosterRow {
  pubkey: string;
  dhPub: string;
  fingerprint: string;
  role: number;
  platform: string;
  name: string;
  approvedAt: number;
  revokedAt: number;
  approvedBy: string;
  standing: "approved" | "pending" | "revoked" | "untrusted" | "absent";
}

/**
 * The roster as this device last verified it, with each entry's standing.
 * Decorated with the approvals and revocations this device has signed but not
 * yet published, so the screen reflects what the person just did.
 */
export async function roster(v: VaultHandle): Promise<RosterRow[]> {
  const head = await integrity.getHead();
  if (!head) return [];
  const rows = v.rosterView(Uint8Array.from(head.envelope)) as RosterRow[];
  const edits = await integrity.rosterEdits();
  for (const u of edits.upserts) {
    const r = rows.find((x) => x.pubkey === u.pubkey);
    const row: RosterRow = {
      pubkey: u.pubkey,
      dhPub: u.dhPub ?? ZERO_KEY,
      fingerprint: fingerprintOf(u.pubkey, u.dhPub ?? ZERO_KEY),
      role: u.role ?? integrity.ROLE_DEVICE,
      platform: u.platform,
      name: u.nameEnc ? v.openDeviceName(u.nameEnc) : r?.name ?? "",
      approvedAt: u.approvedAt,
      revokedAt: u.revokedAt,
      approvedBy: u.approvedBy ?? ZERO_KEY,
      standing: "approved",
    };
    if (r) Object.assign(r, row);
    else rows.push(row);
  }
  for (const pk of edits.revoke) {
    const r = rows.find((x) => x.pubkey === pk);
    if (r) r.standing = "revoked";
  }
  return rows;
}

/** Active, approved guardians, as the core wants them for wrapping. */
async function activeGuardians(v: VaultHandle): Promise<RosterRow[]> {
  return (await roster(v)).filter((r) => r.role === integrity.ROLE_GUARDIAN && r.standing === "approved" && r.revokedAt === 0);
}

async function queueUpsert(entry: DeviceRecord): Promise<void> {
  const e = await integrity.rosterEdits();
  e.upserts = e.upserts.filter((u) => u.pubkey !== entry.pubkey).concat(entry);
  await integrity.setRosterEdits(e);
}

export async function queueRevoke(pubkey: string): Promise<void> {
  const e = await integrity.rosterEdits();
  if (!e.revoke.includes(pubkey)) e.revoke.push(pubkey);
  e.upserts = e.upserts.filter((u) => u.pubkey !== pubkey);
  await integrity.setRosterEdits(e);
}

// ===================================================== DEVICE APPROVAL (SAS)

interface JoinState {
  id: string;
  nonce: string;
}
let joining: JoinState | null = null;
let approving: { id: string; joiner: { signPub: string; dhPub: string; platform: string }; nonce: string } | null = null;

/** The joining device: announce itself and wait for an approved device. */
export async function enrolStart(): Promise<{ id: string }> {
  const d = await myDevice();
  const nonce = randomHex(16);
  const { id } = await endpoints.enrolRequest(d.handle.signPublic(), d.handle.dhPublic(), "web", nonce);
  joining = { id, nonce };
  return { id };
}

/** The joining device polls until an approver claims it, then shows the SAS. */
export async function enrolPoll(v: VaultHandle): Promise<{ status: string; sas: string | null }> {
  if (!joining) return { status: "idle", sas: null };
  const e = await endpoints.enrolment(joining.id);
  if (e.status === "claimed" && e.approverSignPub && e.approverDhPub) {
    const d = await myDevice();
    // Computed here from what this device knows of itself and what the server
    // relayed about the approver. If the server swapped a key, the six digits
    // on the two screens will not match — which is the whole ceremony.
    const sas = computeSas(fingerprintOf(e.approverSignPub, e.approverDhPub), d.handle.fingerprint(), v.vaultId(), hexToBytes(e.nonce));
    return { status: e.status, sas };
  }
  if (e.status === "approved") joining = null;
  return { status: e.status, sas: null };
}

export async function enrolments(): Promise<Array<{ id: string; platform: string; createdAt: string; status: string; fingerprint: string }>> {
  const d = await myDevice();
  const { enrolments: list } = await endpoints.enrolments();
  return list
    .filter((e) => e.signPub !== d.handle.signPublic())
    .map((e) => ({ id: e.id, platform: e.platform, createdAt: e.createdAt, status: e.status, fingerprint: fingerprintOf(e.signPub, e.dhPub) }));
}

/** An approved device takes on an enrolment and computes the same six digits. */
export async function enrolClaim(v: VaultHandle, id: string): Promise<{ sas: string }> {
  const d = await myDevice();
  const me = (await roster(v)).find((r) => r.pubkey === d.handle.signPublic());
  if (!me || me.standing !== "approved") {
    throw new Error("only an approved device can approve another — this one is not approved yet");
  }
  await endpoints.enrolClaim(id, d.handle.signPublic(), d.handle.dhPublic());
  const e = await endpoints.enrolment(id);
  const sas = computeSas(d.handle.fingerprint(), fingerprintOf(e.signPub, e.dhPub), v.vaultId(), hexToBytes(e.nonce));
  approving = { id, joiner: { signPub: e.signPub, dhPub: e.dhPub, platform: e.platform }, nonce: e.nonce };
  return { sas };
}

/**
 * The person confirmed the six digits match. Sign the new device into the
 * roster. The signature is what makes this an act of *this* device: a roster
 * entry that merely claims an approver, without the approver's signature over
 * both of the new device's keys, is refused by every guardian.
 */
export async function enrolApprove(v: VaultHandle, id: string): Promise<void> {
  if (!approving || approving.id !== id) throw new Error("that approval is no longer open — start again");
  const d = await myDevice();
  const at = Date.now();
  const { joiner } = approving;
  const existing = (await integrity.getHead())?.devices.find((x) => x.pubkey === joiner.signPub);
  await queueUpsert({
    pubkey: joiner.signPub,
    platform: joiner.platform,
    approvedAt: at,
    revokedAt: 0,
    role: integrity.ROLE_DEVICE,
    dhPub: joiner.dhPub,
    approvedBy: d.handle.signPublic(),
    approvalSig: d.handle.signApproval(v.vaultId(), joiner.signPub, joiner.dhPub, integrity.ROLE_DEVICE, at),
    nameEnc: existing?.nameEnc ?? "",
  });
  await endpoints.enrolComplete(id, "approved");
  approving = null;
}

// ============================================ "NEW DEVICE ADDED" (2026-10-13)
//
// A device that signs in with the account name and main password adds itself to
// the roster on first contact (core/src/manifest.rs, `first_contact`) — owner
// decision: one simple sign-in everywhere. It is never silent: when this device
// sees a device appear in a verified roster that was not in the previous one, it
// says so ("New device added … not you? Remove it"), on the screen of the person
// who can act on it.

export interface AutoAdded {
  name: string;
  platform: string;
  at: number;
}

let newlySeen: AutoAdded[] = [];

/** Devices that joined since this device last looked, newest first. */
export function recentAutoAdded(): AutoAdded[] {
  return newlySeen;
}

export function dismissAutoAdded(): void {
  newlySeen = [];
}

/**
 * Compare the roster before and after a verified sync. Nothing is reported on
 * this device's first sync (there is no "before" to compare with), nor for
 * this device itself.
 */
export function noteNewDevices(before: integrity.DeviceRecord[] | null, after: integrity.DeviceRecord[] | null, mePub: string): void {
  if (!before || !after) return;
  const known = new Set(before.map((d) => d.pubkey));
  for (const d of after) {
    if (known.has(d.pubkey) || d.pubkey === mePub || d.revokedAt > 0) continue;
    if ((d.role ?? integrity.ROLE_DEVICE) !== integrity.ROLE_DEVICE) continue;
    newlySeen = [{ name: "", platform: d.platform, at: d.approvedAt || Date.now() }, ...newlySeen].slice(0, 5);
  }
}

export async function enrolReject(id: string): Promise<void> {
  try {
    await endpoints.enrolComplete(id, "rejected");
  } finally {
    approving = null;
  }
}

// ======================================================= GUARDIAN PAIRING

let pairing: { id: string; code: string; nonce: string; identityPub: string } | null = null;

/** Vault side: open a pairing and get a code to type into the guardian. */
export async function pairOpen(v: VaultHandle): Promise<{ code: string }> {
  const d = await myDevice();
  const me = (await roster(v)).find((r) => r.pubkey === d.handle.signPublic());
  if (!me || me.standing !== "approved") {
    throw new Error("pair guardians from an approved device — this one is not approved yet");
  }
  const identityPub = v.identityPublic();
  const r = await endpoints.pairingOpen(d.handle.signPublic(), d.handle.dhPublic(), v.vaultId(), identityPub);
  pairing = { id: r.id, code: r.code, nonce: r.nonce, identityPub };
  return { code: r.code };
}

/** Vault side: wait for the guardian to enter the code, then show the SAS. */
export async function pairPoll(v: VaultHandle): Promise<{ status: string; sas: string | null }> {
  if (!pairing) return { status: "idle", sas: null };
  const p = await endpoints.pairing(pairing.id);
  if (p.status === "redeemed" && p.guardianSignPub && p.guardianDhPub) {
    const d = await myDevice();
    const sas = computeSas(
      d.handle.fingerprint(),
      fingerprintOf(p.guardianSignPub, p.guardianDhPub),
      `${v.vaultId()}:${pairing.identityPub}`,
      hexToBytes(pairing.nonce),
    );
    return { status: p.status, sas };
  }
  return { status: p.status, sas: null };
}

/** Vault side: the digits matched. Sign the guardian into the roster. */
export async function pairConfirm(v: VaultHandle, name: string): Promise<void> {
  if (!pairing) throw new Error("no pairing is open");
  const p = await endpoints.pairing(pairing.id);
  if (!p.guardianSignPub || !p.guardianDhPub) throw new Error("the guardian has not entered the code yet");
  const d = await myDevice();
  const at = Date.now();
  await queueUpsert({
    pubkey: p.guardianSignPub,
    platform: "guardian",
    approvedAt: at,
    revokedAt: 0,
    role: integrity.ROLE_GUARDIAN,
    dhPub: p.guardianDhPub,
    approvedBy: d.handle.signPublic(),
    approvalSig: d.handle.signApproval(v.vaultId(), p.guardianSignPub, p.guardianDhPub, integrity.ROLE_GUARDIAN, at),
    nameEnc: v.sealDeviceName(name.trim().slice(0, 60) || "Guardian"),
  });
  await endpoints.pairingConfirm(pairing.id);
  pairing = null;
}

export function pairCancel(): void {
  pairing = null;
}

export async function revokeGuardian(pubkey: string): Promise<void> {
  await queueRevoke(pubkey);
  // The roster decides; this makes the server stop serving it at once as well.
  await endpoints.guardianRevoke(pubkey).catch(() => undefined);
}

// ============================================================ GUARD AN ITEM

export async function guardItem(v: VaultHandle, id: string, dual: boolean, allowSingle: boolean): Promise<void> {
  const guardians = await activeGuardians(v);
  if (dual && guardians.length < 2) throw new Error("dual control needs two guardians");
  if (!dual && guardians.length === 0) throw new Error("add a guardian first");
  // Part IX §3: a single guardian is a single point of permanent loss. Allowed
  // only with an explicit, warned choice — and the recovery key is still a
  // guardian of last resort if one is set.
  if (!dual && guardians.length < 2 && !allowSingle) {
    throw new Error("SINGLE_GUARDIAN");
  }
  const chosen = dual ? guardians.slice(0, 2) : guardians;
  const saved = v.guard(
    id,
    chosen.map((g) => ({ signPub: g.pubkey, dhPub: g.dhPub })),
    dual,
    Date.now(),
  );
  await store.putRecord(saved.id, saved.envelope);
  await sync.markDirty("record", saved.id);
  saved.free();
}

// ========================================================= REVEAL (desktop)

export type RevealStatus =
  | { kind: "sent"; guardians: string[]; digits: string; expiresAt: number }
  | { kind: "denied"; by: string };

/**
 * Ask a guardian to open a guarded item (Part IX §3, steps 1–7).
 *
 * The request is signed by this device, sealed to each guardian that can open
 * the item, and relayed. The answer comes back sealed to a one-time key made for
 * this request alone. When a `Z` arrives, the item is opened **and ratcheted in
 * the same core call** — there is no path that opens without re-wrapping, so
 * the `Z` just released never opens anything again.
 */
export async function requestReveal(
  v: VaultHandle,
  id: string,
  onStatus: (s: RevealStatus) => void,
  /**
   * `unguard` returns the item to standard tier instead of re-wrapping it. It
   * takes the same guardian approval as opening does — removing the protection
   * without one would simply be the bypass.
   */
  mode: "open" | "unguard" = "open",
): Promise<{ password: string; notes: string }> {
  const info = v.guardedInfo(id) as { ePub: string; dual: boolean; guardianIds: string[] } | null;
  if (!info) throw new Error("this item is not guarded");

  const d = await myDevice();
  const rows = await roster(v);
  const me = rows.find((r) => r.pubkey === d.handle.signPublic());
  if (!me || me.standing !== "approved") {
    throw new Error("this device has not been approved yet — a guardian will not answer it. Approve it from another of your devices first.");
  }

  const guardians = rows.filter((r) => r.role === integrity.ROLE_GUARDIAN && r.standing === "approved" && r.revokedAt === 0);
  const byId = new Map(guardians.map((g) => [guardianIdOf(g.pubkey, g.dhPub), g]));
  const targets = info.guardianIds.map((gid) => byId.get(gid)).filter((g): g is RosterRow => g !== undefined);
  if (targets.length === 0) throw new Error("none of this item's guardians is still in the roster — use your recovery key to open it");
  if (info.dual && targets.length < 2) throw new Error("one of this item's two guardians is no longer in the roster");

  const view = v.view(id) as { title: string };
  const deviceName = d.identity.name || defaultDeviceName();
  // Number matching: the person must type these two digits on the guardian, so
  // a request cannot be approved by a blind tap.
  const digits = String(crypto.getRandomValues(new Uint8Array(1))[0]! % 100).padStart(2, "0");
  const session = DeviceHandle.generate();
  const issuedAt = Date.now();

  const sent: Array<{ requestId: string; guardian: RosterRow }> = [];
  try {
    for (const g of targets) {
      const requestId = crypto.randomUUID();
      const other = info.dual ? targets.find((t) => t.pubkey !== g.pubkey)?.name || "your other guardian" : null;
      const body = enc.encode(
        JSON.stringify({
          v: 1,
          requestId,
          vaultId: v.vaultId(),
          itemId: id,
          itemTitle: view.title || "(untitled)",
          deviceName,
          requesterSignPub: d.handle.signPublic(),
          sessionPub: session.dhPublic(),
          ePub: info.ePub,
          issuedAt,
          matchDigits: digits,
          dual: info.dual,
          otherGuardian: other,
        }),
      );
      const payload = enc.encode(JSON.stringify({ request: b64.encode(body), sig: d.handle.sign(REQ_DOMAIN, body) }));
      const sealed = sealTo(g.dhPub, reqContext(requestId), payload);
      await endpoints.relaySend(requestId, g.pubkey, b64.encode(sealed));
      sent.push({ requestId, guardian: g });
    }
    onStatus({ kind: "sent", guardians: sent.map((s) => s.guardian.name || "Guardian"), digits, expiresAt: issuedAt + REQUEST_TTL_MS });

    const zs = new Map<string, Uint8Array>(); // guardian pubkey -> Z
    const pending = new Set(sent.map((s) => s.requestId));
    const denied: string[] = [];

    while (Date.now() < issuedAt + REQUEST_TTL_MS + 5_000 && pending.size > 0) {
      await new Promise((r) => setTimeout(r, 1500));
      for (const s of sent) {
        if (!pending.has(s.requestId)) continue;
        let got;
        try {
          got = await endpoints.relayCollect(s.requestId);
        } catch (e) {
          if (e instanceof ApiError && e.status === 404) {
            pending.delete(s.requestId);
            continue;
          }
          throw e;
        }
        if (got.status !== "answered") continue;
        pending.delete(s.requestId);

        const opened = session.openSealed(respContext(s.requestId), b64.decode(got.sealed));
        const envelope = JSON.parse(dec.decode(opened)) as { response: string; sig: string };
        const bytes = b64.decode(envelope.response);
        // The answer must be signed by the guardian it was addressed to — the
        // one in the signed roster — or it is not an answer.
        if (!verifySignature(s.guardian.pubkey, RESP_DOMAIN, bytes, envelope.sig)) {
          throw new Error("a guardian's answer carried a signature that does not verify — it was not produced by that guardian");
        }
        const resp = JSON.parse(dec.decode(bytes)) as { requestId: string; approved: boolean; z: string | null };
        if (resp.requestId !== s.requestId) throw new Error("a guardian's answer was for a different request");
        if (!resp.approved || !resp.z) {
          denied.push(s.guardian.name || "a guardian");
          onStatus({ kind: "denied", by: s.guardian.name || "a guardian" });
          // Dual control: one denial ends it. Otherwise, wait for the others.
          if (info.dual || denied.length === sent.length) {
            throw new Error(`Access was denied on ${denied.join(" and ")}.`);
          }
          continue;
        }
        zs.set(s.guardian.pubkey, hexToBytes(resp.z));

        if (!info.dual) {
          return openAndRatchet(v, id, guardianIdOf(s.guardian.pubkey, s.guardian.dhPub), zs.get(s.guardian.pubkey)!, new Uint8Array(0), false);
        }
        if (info.dual && zs.size === 2) {
          const [a, b] = targets;
          return openAndRatchet(v, id, "", zs.get(a!.pubkey)!, zs.get(b!.pubkey)!, true, targets);
        }
      }
    }
    throw new Error(
      info.dual && zs.size === 1
        ? "Only one of the two guardians approved within 60 seconds. Both are needed."
        : "No guardian answered within 60 seconds. Check that your guardian is open and online.",
    );
  } finally {
    session.free();
  }

  async function openAndRatchet(
    handle: VaultHandle,
    itemId: string,
    gid: string,
    za: Uint8Array,
    zb: Uint8Array,
    dual: boolean,
    pair?: RosterRow[],
  ): Promise<{ password: string; notes: string }> {
    if (mode === "unguard") {
      const saved = handle.unguard(itemId, gid, za, zb, Date.now());
      za.fill(0);
      zb.fill(0);
      await store.putRecord(saved.id, saved.envelope);
      await sync.markDirty("record", saved.id);
      saved.free();
      return { password: "", notes: "" };
    }
    // Ratchet to the current guardian set — which also carries the item forward
    // if a guardian has been added or revoked since it was last wrapped.
    const current = dual && pair ? pair : await activeGuardians(handle);
    const opened = handle.openGuarded(
      itemId,
      gid,
      za,
      zb,
      current.map((g) => ({ signPub: g.pubkey, dhPub: g.dhPub })),
      Date.now(),
    );
    za.fill(0);
    zb.fill(0);
    const save = opened.save;
    await store.putRecord(save.id, save.envelope);
    await sync.markDirty("record", save.id);
    const out = { password: opened.password, notes: opened.notes };
    opened.free();
    return out;
  }
}

// =========================================================== GUARDIAN MODE

interface VerifiedRequest {
  requestId: string;
  itemTitle: string;
  deviceName: string;
  platform: string;
  issuedAt: number;
  matchDigits: string;
  ePub: string;
  sessionPub: string;
  dual: boolean;
  otherGuardian: string | null;
  today: number;
}

let guardianHandle: DeviceHandle | null = null;
const verified = new Map<string, VerifiedRequest>();
let pendingPairing: {
  vaultId: string;
  identityPub: string;
  deviceSignPub: string;
  sas: string;
} | null = null;

async function guardianKeys(): Promise<{ state: integrity.GuardianState; handle: DeviceHandle }> {
  const state = await integrity.guardianState();
  if (!state) throw new Error("this browser is not set up as a guardian");
  guardianHandle ??= DeviceHandle.load(Uint8Array.from(state.seed));
  return { state, handle: guardianHandle };
}

export async function isGuardian(): Promise<boolean> {
  return (await integrity.guardianState()) !== null;
}

export async function guardianCreate(name: string): Promise<void> {
  if (await integrity.guardianState()) return;
  const h = DeviceHandle.generate();
  await integrity.setGuardianState({
    seed: [...h.exportSeed()],
    name: name.trim().slice(0, 60) || "Guardian",
    lastCounter: 0,
    seen: [],
    arrivals: [],
    log: [],
  });
  guardianHandle = h;
}

export async function guardianStatus(): Promise<{
  exists: boolean;
  name: string;
  fingerprint: string;
  paired: boolean;
  pairedAt: number | null;
  lockedOut: boolean;
  log: integrity.GuardianState["log"];
  signedIn: boolean;
}> {
  const state = await integrity.guardianState();
  if (!state) {
    return { exists: false, name: "", fingerprint: "", paired: false, pairedAt: null, lockedOut: false, log: [], signedIn: false };
  }
  const { handle } = await guardianKeys();
  let signedIn = false;
  try {
    signedIn = (await endpoints.session()).guardian === true;
  } catch {
    signedIn = false;
  }
  return {
    exists: true,
    name: state.name,
    fingerprint: handle.fingerprint(),
    paired: Boolean(state.pairing),
    pairedAt: state.pairing?.pairedAt ?? null,
    lockedOut: Boolean(state.lockedOutAt),
    log: state.log.slice(-30).reverse(),
    signedIn,
  };
}

/** Guardian side: enter the code shown on the vault device; get the SAS. */
export async function guardianRedeem(code: string): Promise<{ sas: string }> {
  const { handle } = await guardianKeys();
  const p = await endpoints.pairingRedeem(code.trim().toUpperCase(), handle.signPublic(), handle.dhPublic());
  const sas = computeSas(
    fingerprintOf(p.deviceSignPub, p.deviceDhPub),
    handle.fingerprint(),
    `${p.vaultId}:${p.identityPub}`,
    hexToBytes(p.nonce),
  );
  pendingPairing = { vaultId: p.vaultId, identityPub: p.identityPub, deviceSignPub: p.deviceSignPub, sas };
  return { sas };
}

/**
 * Guardian side: the person confirmed the digits match. From now on this
 * guardian answers only devices whose approval chains back to the device it
 * just compared digits with, in manifests signed by the vault identity key it
 * just learned — both confirmed by that comparison.
 */
export async function guardianConfirm(matches: boolean): Promise<void> {
  const state = await integrity.guardianState();
  if (!state || !pendingPairing) throw new Error("no pairing in progress");
  if (matches) {
    state.pairing = {
      vaultId: pendingPairing.vaultId,
      identityPub: pendingPairing.identityPub,
      anchor: pendingPairing.deviceSignPub,
      pairedAt: Date.now(),
    };
    state.lastCounter = 0;
    await integrity.setGuardianState(state);
  }
  pendingPairing = null;
}

function logEntry(state: integrity.GuardianState, e: Omit<integrity.GuardianState["log"][number], "at">): void {
  state.log.push({ at: Date.now(), ...e });
  state.log = state.log.slice(-200);
}

/**
 * Guardian side: collect requests and verify each one before anything is shown.
 *
 * Every check happens here, on the guardian, against things the guardian was
 * given at pairing and confirmed by comparing six digits:
 *
 *   1. It opens only if sealed to this guardian.
 *   2. The requester's signature verifies over the exact request bytes.
 *   3. The manifest verifies under the vault identity key and is not older than
 *      one already seen.
 *   4. The requester is in that roster, not revoked, and approved through a
 *      chain of signatures back to the device this guardian paired with.
 *   5. It is fresh, unseen, and not part of a burst.
 *
 * A request failing any of them is never shown as something to approve. It is
 * logged, prominently, because a forged request is evidence of an attack.
 */
export async function guardianInbox(): Promise<{ requests: VerifiedRequest[]; lockedOut: boolean; rejected: number }> {
  const { state, handle } = await guardianKeys();
  if (!state.pairing) return { requests: [], lockedOut: false, rejected: 0 };
  const pairingInfo = state.pairing;

  const { requests, recent } = await endpoints.relayInbox();
  let rejected = 0;
  const now = Date.now();

  for (const r of requests) {
    if (verified.has(r.requestId) || state.seen.includes(r.requestId)) continue;
    state.seen = [...state.seen, r.requestId].slice(-500);
    state.arrivals = [...state.arrivals.filter((t) => now - t < BURST_WINDOW_MS), now];

    const reject = (reason: string) => {
      rejected++;
      logEntry(state, { requestId: r.requestId, item: "—", device: "—", outcome: `refused: ${reason}` });
    };

    let payload: { request: string; sig: string };
    try {
      payload = JSON.parse(dec.decode(handle.openSealed(reqContext(r.requestId), b64.decode(r.sealed))));
    } catch {
      reject("could not be opened — not sealed to this guardian");
      continue;
    }
    const bytes = b64.decode(payload.request);
    let req: {
      requestId: string;
      vaultId: string;
      itemTitle: string;
      deviceName: string;
      requesterSignPub: string;
      sessionPub: string;
      ePub: string;
      issuedAt: number;
      matchDigits: string;
      dual: boolean;
      otherGuardian: string | null;
    };
    try {
      req = JSON.parse(dec.decode(bytes));
    } catch {
      reject("malformed");
      continue;
    }
    if (!verifySignature(req.requesterSignPub, REQ_DOMAIN, bytes, payload.sig)) {
      reject("signature does not verify");
      continue;
    }
    if (req.requestId !== r.requestId || req.vaultId !== pairingInfo.vaultId) {
      reject("addressed to another request or vault");
      continue;
    }
    if (Math.abs(now - req.issuedAt) > REQUEST_TTL_MS + CLOCK_SKEW_MS) {
      reject("expired");
      continue;
    }

    // The roster, verified here — never taken from the server's word.
    let check: { counter: number; standing: string; platform: string };
    try {
      const m = await endpoints.getManifest();
      if (!m.envelope) {
        reject("the vault has no signed roster");
        continue;
      }
      check = guardianCheck(b64.decode(m.envelope), pairingInfo.identityPub, pairingInfo.vaultId, state.lastCounter, req.requesterSignPub, [pairingInfo.anchor]);
      state.lastCounter = Math.max(state.lastCounter, check.counter);
    } catch (e) {
      reject(`roster check failed (${e instanceof Error ? e.message : String(e)})`);
      continue;
    }
    if (check.standing !== "approved") {
      reject(`requesting device is ${check.standing === "pending" ? "not approved" : check.standing}`);
      continue;
    }

    verified.set(r.requestId, {
      requestId: r.requestId,
      itemTitle: req.itemTitle,
      deviceName: req.deviceName,
      platform: check.platform,
      issuedAt: req.issuedAt,
      matchDigits: req.matchDigits,
      ePub: req.ePub,
      sessionPub: req.sessionPub,
      dual: req.dual,
      otherGuardian: req.otherGuardian,
      today: recent.day,
    });
  }

  // Burst lockout (Part IX §3): malware iterating the vault trips it here. It
  // denies everything pending and stays tripped until a person clears it.
  if (state.arrivals.length > BURST_LIMIT && !state.lockedOutAt) {
    state.lockedOutAt = now;
    for (const [id] of verified) await answer(state, handle, id, false, "denied automatically: burst lockout");
    logEntry(state, { requestId: "—", item: "—", device: "—", outcome: `burst lockout: ${state.arrivals.length} requests in a minute` });
  }
  if (state.lockedOutAt) {
    for (const [id] of verified) await answer(state, handle, id, false, "denied automatically: locked out");
  }

  // Drop anything that has expired while waiting for a person.
  for (const [id, v] of verified) {
    if (now - v.issuedAt > REQUEST_TTL_MS) {
      verified.delete(id);
      logEntry(state, { requestId: id, item: v.itemTitle, device: v.deviceName, outcome: "expired unanswered" });
    }
  }

  await integrity.setGuardianState(state);
  return { requests: [...verified.values()], lockedOut: Boolean(state.lockedOutAt), rejected };
}

/** Guardian side: the person decided. Number matching is checked here too. */
export async function guardianDecide(requestId: string, approve: boolean, typedDigits: string): Promise<void> {
  const { state, handle } = await guardianKeys();
  const req = verified.get(requestId);
  if (!req) throw new Error("that request is no longer waiting — it may have expired");
  if (approve && typedDigits.trim() !== req.matchDigits) {
    throw new Error("those are not the two digits shown on the requesting device");
  }
  if (approve && state.lockedOutAt) throw new Error("this guardian is locked out — clear the lockout first");
  await answer(state, handle, requestId, approve, approve ? "approved" : "denied");
  await integrity.setGuardianState(state);
}

async function answer(
  state: integrity.GuardianState,
  handle: DeviceHandle,
  requestId: string,
  approve: boolean,
  outcome: string,
): Promise<void> {
  const req = verified.get(requestId);
  if (!req) return;
  verified.delete(requestId);
  const z = approve ? bytesToHex(handle.guardianZ(req.ePub)) : null;
  const bytes = enc.encode(
    JSON.stringify({ v: 1, requestId, approved: approve, z, guardianSignPub: handle.signPublic(), respondedAt: Date.now() }),
  );
  const payload = enc.encode(JSON.stringify({ response: b64.encode(bytes), sig: handle.sign(RESP_DOMAIN, bytes) }));
  const sealed = sealTo(req.sessionPub, respContext(requestId), payload);
  try {
    await endpoints.relayRespond(requestId, b64.encode(sealed));
  } catch {
    outcome += " (could not be delivered — the request had expired)";
  }
  logEntry(state, { requestId, item: req.itemTitle, device: req.deviceName, outcome });
}

export async function guardianClearLockout(): Promise<void> {
  const state = await integrity.guardianState();
  if (!state) return;
  delete state.lockedOutAt;
  state.arrivals = [];
  await integrity.setGuardianState(state);
}
