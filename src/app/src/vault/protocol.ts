// The message protocol between the page and the vault worker.
//
// This is the web build's security boundary. The worker holds the WASM core, the
// keys, the decrypted records and IndexedDB. The page holds only what it renders.
// Every verb here is deliberate: there is no "get key", no "dump vault", and no
// path by which an envelope reaches the page.

import type { SaveDecision } from "./logins";
import type { SharedInfo, SharedPerson } from "./shared-sync";
export type { SharedInfo, SharedPerson } from "./shared-sync";

export type KdfProfile = "desktop" | "mobile";

export interface RecordInput {
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
  tags: string[];
}

export interface Summary {
  id: string;
  title: string;
  username: string;
  url: string;
  updatedAt: number;
  /** Its password and notes need a guardian to open (Part IX). */
  guarded: boolean;
}

export interface RecordView {
  id: string;
  title: string;
  username: string;
  url: string;
  notes: string;
  tags: string[];
  hasPassword: boolean;
  revision: number;
  createdAt: number;
  updatedAt: number;
  guarded: boolean;
  /** Guarded under dual control: both guardians must approve every opening. */
  dual?: boolean;
}

/** One device or guardian as the signed roster records it. */
export interface RosterRow {
  pubkey: string;
  dhPub: string;
  fingerprint: string;
  /** 1 = device, 2 = guardian. */
  role: number;
  platform: string;
  name: string;
  approvedAt: number;
  revokedAt: number;
  approvedBy: string;
  standing: "approved" | "pending" | "revoked" | "untrusted" | "absent";
}

/** A request waiting on a guardian, verified before it is ever shown. */
export interface GuardianRequest {
  requestId: string;
  itemTitle: string;
  deviceName: string;
  platform: string;
  issuedAt: number;
  matchDigits: string;
  dual: boolean;
  otherGuardian: string | null;
  today: number;
}

export type RevealStatus =
  | { kind: "sent"; guardians: string[]; digits: string; expiresAt: number }
  | { kind: "denied"; by: string };

/** Tier A presence gate (Part IX §2). */
export interface PresencePolicy {
  enabled: boolean;
  /** One prompt per working interaction, not per field. Capped at five minutes. */
  graceMs: number;
}

export const PRESENCE_DEFAULT: PresencePolicy = { enabled: true, graceMs: 5 * 60_000 };
export const PRESENCE_REQUIRED = "PRESENCE_REQUIRED";
/** Account sign-in passed the passphrase step; a code from the authenticator app is next. */
export const TWO_FACTOR_REQUIRED = "TWO_FACTOR_REQUIRED";

export interface FileSummary {
  id: string;
  filename: string;
  mimeType: string;
  byteLength: number;
  revision: number;
  createdAt: number;
  modifiedAt: number;
}

/**
 * Largest document rendered inside the app. Above this the bytes are not brought
 * into the page at all; the only way to open it is an explicit download, which
 * writes plaintext to disk.
 */
export const MAX_INLINE_VIEW_BYTES = 64 * 1024 * 1024;

export interface FileBytes {
  filename: string;
  mimeType: string;
  bytes: Uint8Array;
  /** BLAKE3 of the plaintext, recomputed by the core at import time. */
  contentHash: string;
}

export interface SyncStatus {
  /** False when local storage is unusable: sync has nothing to read or write. */
  storageOk: boolean;
  authenticated: boolean;
  cursor: number;
  pendingRecords: number;
  pendingFiles: number;
  lastSyncAt: number | null;
  lastError: string | null;
}

export interface SyncOutcome {
  pulled: { records: number; files: number };
  pushed: { records: number; files: number };
  cursor: number;
  /** Objects the server sent that would not decrypt. Never silently dropped. */
  rejected: string[];
}

export interface GenOptions {
  length: number;
  lowercase: boolean;
  uppercase: boolean;
  digits: boolean;
  symbols: boolean;
}

export interface Status {
  exists: boolean;
  /** The server holds a vault for this account, recoverable with the passphrase. */
  remoteAvailable: boolean;
  unlocked: boolean;
  ladderLevel: number;
  dataClass: string;
  /** Consecutive failed unlock attempts. */
  failures: number;
  /** Time left on the unlock penalty, in milliseconds. */
  lockoutMsRemaining: number;
  /** False when the vault is running from memory because storage is unusable. */
  persistent: boolean;
  /** Why storage is unavailable, when it is. */
  storageReason: string | null;
  /** This browser is a guardian for another device's vault, and holds no vault. */
  guardianMode: boolean;
}


/**
 * Fold an account name to its canonical form.
 *
 * The server does exactly this before it stores or looks up a label, and the
 * client must sign the *folded* value — a signature over "Alice" will not verify
 * against the account named "alice".
 */
export function foldLabel(raw: string): string {
  return raw.trim().toLowerCase();
}

/**
 * The sign-in name is an email address (since 2026-10-13). Accounts made before
 * that used a short name of a narrow alphabet; signing in with one still works.
 * 64 characters at most — the core signs the name with a one-byte length.
 */
export const EMAIL_PATTERN = /^[a-z0-9][a-z0-9._%+-]*@[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/;
export const ACCOUNT_LABEL_PATTERN = /^[a-z0-9][a-z0-9._-]{2,63}$/;

/** For signing up: an email address only. */
export function emailError(raw: string): string | null {
  const label = foldLabel(raw);
  if (!label) return "Type your email address.";
  if (label.length > 64 || !EMAIL_PATTERN.test(label)) return "That doesn't look like an email address.";
  return null;
}

/** For signing in: an email address, or an account name from before emails. */
export function accountLabelError(raw: string): string | null {
  const label = foldLabel(raw);
  if (!label) return "Type your email address.";
  if (label.length > 64 || !(EMAIL_PATTERN.test(label) || ACCOUNT_LABEL_PATTERN.test(label))) {
    return "That doesn't look like an email address.";
  }
  return null;
}

/** Clipboard time-to-live choices, in milliseconds. There is no "never clear". */
export const CLIPBOARD_TTL_CHOICES_MS = [10_000, 20_000, 30_000, 60_000, 120_000] as const;
export const CLIPBOARD_TTL_DEFAULT_MS = 20_000;

/** Why the vault locked. Shown to the user so an unexpected lock is never silent. */
export type LockReason = "manual" | "idle" | "hidden" | "shutdown";

export interface LockPolicy {
  /** Lock after this many milliseconds without user activity. */
  idleMs: number;
  /** Lock this long after the tab is hidden. 0 disables. */
  hiddenMs: number;
  /** Show a countdown this long before an idle lock fires. */
  warnMs: number;
}

// Owner decision 2026-10-13: lock after 4 hours of no use by default, and do not
// lock just because another tab is in front. "Never" (0) is offered as a choice.
export const LOCK_POLICY_DEFAULT: LockPolicy = {
  idleMs: 4 * 60 * 60_000,
  hiddenMs: 0,
  warnMs: 60_000,
};

/** 0 = never lock by itself (still locks when the browser closes or Lock is pressed). */
export const IDLE_CHOICES_MS = [5 * 60_000, 15 * 60_000, 60 * 60_000, 4 * 60 * 60_000, 8 * 60 * 60_000, 0] as const;

export interface UnlockInfo {
  count: number;
  fileCount: number;
  /** Documents whose header failed to decrypt. Surfaced, never dropped. */
  filesFailed: string[];
  kdfMemoryMib: number;
  /** Envelopes that failed to decrypt. Surfaced, never silently dropped. */
  failed: string[];
  /**
   * Whether the vault key sits in OS-locked pages. Always false in the browser —
   * WebAssembly has no page-locking primitive (master spec, Part VIII §9).
   */
  keyPagesLocked: boolean;
}

/** Request name → [params, result]. */
export interface Api {
  status: [void, Status];
  create: [{ passphrase: Uint8Array; profile: KdfProfile }, UnlockInfo];
  unlock: [{ passphrase: Uint8Array }, UnlockInfo];
  lock: [{ reason?: LockReason }, void];
  /** User activity on the page; resets the idle timer inside the worker. */
  touch: [void, void];
  /** Page visibility changed; the worker owns the hidden-lock timer. */
  visibility: [{ hidden: boolean }, void];
  setLockPolicy: [{ policy: LockPolicy }, void];
  search: [{ query: string }, Summary[]];
  /** The email (account name) this vault's online copy is under, once open; null if none. */
  accountLabel: [void, string | null];
  // ---- shared vaults (docs/ORGANIZATIONS_PLAN.md, layer 2)
  /** Shared vaults this person can open, after fetching what changed. */
  sharedRefresh: [void, SharedInfo[]];
  sharedCreate: [{ orgId: string; name: string }, { id: string }];
  sharedItems: [{ sharedId: string; query: string }, Summary[]];
  sharedView: [{ sharedId: string; id: string }, RecordView];
  /** The only verb that returns a shared password; "confirm it's you" applies. */
  sharedReveal: [{ sharedId: string; id: string }, string];
  sharedSave: [{ sharedId: string; id?: string; input: RecordInput }, { id: string; revision: number }];
  sharedRemove: [{ sharedId: string; id: string }, void];
  sharedPeople: [
    { sharedId: string },
    { members: Array<{ userId: string; email: string | null; canManage: boolean; you: boolean }>; others: SharedPerson[]; rotationDue: boolean },
  ];
  sharedGrant: [{ sharedId: string; userId: string; canManage: boolean }, void];
  /** Take someone's access away and change the key straight after. */
  sharedRevoke: [{ sharedId: string; userId: string }, void];
  sharedRotate: [{ sharedId: string }, void];
  sharedDelete: [{ sharedId: string }, void];
  /** This person's sharing-key fingerprint, to compare with others. */
  sharingFingerprint: [void, string];
  /** Personal and shared logins together, shared ones by "shared:" reference (the extension's popup). */
  searchAll: [{ query: string }, Summary[]];
  view: [{ id: string }, RecordView];
  reveal: [{ id: string }, string];
  save: [{ id?: string; input: RecordInput }, { id: string; revision: number }];
  remove: [{ id: string }, void];
  generate: [{ options: GenOptions }, { password: string; bits: number }];
  fileList: [{ query: string }, FileSummary[]];
  /** The File is transferred to the worker; plaintext never sits in the page. */
  fileImport: [{ file: File }, FileSummary];
  fileRead: [{ id: string }, FileBytes];
  fileRemove: [{ id: string }, void];
  storageEstimate: [void, { usageBytes: number; quotaBytes: number } | null];
  syncState: [void, SyncStatus];
  syncNow: [void, SyncOutcome];
  syncLink: [void, { linked: "created" | "exists" }];
  /**
   * Create an account reachable with the passphrase alone, or sign in to one.
   *
   * The passphrase is transferred to the worker and zeroized there, exactly as
   * for `unlock`. What crosses the network is a public key and a signature.
   */
  accountRegister: [{ label: string; passphrase: Uint8Array }, { label: string }];
  accountSignIn: [{ label: string; passphrase: Uint8Array }, { label: string }];
  /** New browser, existing vault: sign in and open it from the server's copy. */
  signInAndOpen: [{ label: string; passphrase: Uint8Array }, UnlockInfo];
  signOut: [void, void];
  /**
   * Integrity state (Part IV). A non-null `fault` means a manifest check failed:
   * sync is halted and stays halted until the user clears it, because an
   * integrity failure is a statement about the server, not about the network.
   */
  integrityState: [
    void,
    {
      fault: { check: string; message: string; at: number } | null;
      /** False when the head cannot be remembered between sessions. */
      headPersisted: boolean;
      incidents: Array<{ at: number; check: string; detail: string }>;
      deviceCount: number;
    },
  ];
  clearIntegrityFault: [void, void];

  /**
   * Recovery and rotation (Part V).
   *
   * `recoveryWords` is the only place 24 words ever cross this boundary, and
   * they cross it once. The core does not keep them and neither does the worker:
   * there is no verb here that reads a recovery key back, because a vault that
   * could show you its own recovery key would not have one.
   */
  recoveryState: [void, { hasKey: boolean; keyGeneration: number }];
  /** The passphrase is required except for the first key of a vault created in this session. */
  createRecoveryKey: [{ passphrase?: Uint8Array }, { words: string }];
  changePassphrase: [{ current: Uint8Array; passphrase: Uint8Array }, { recoveryKeyRetired: boolean }];
  /** Re-keys the whole vault. Returns the new recovery key, shown once. */
  rotateVault: [{ passphrase: Uint8Array }, { words: string; keyGeneration: number; records: number }];
  /**
   * Backups (Part V §6).
   *
   * `backupExport` returns the whole sealed container for the page to save as a
   * file. It is ciphertext: the page holds bytes it cannot read, which is the
   * same arrangement as every other thing the page holds.
   */
  backupExport: [{ passphrase: Uint8Array }, { container: Uint8Array; records: number; files: number }];
  /** Read a container's label without opening it. */
  backupDescribe: [
    { container: Uint8Array },
    {
      backupId: string;
      vaultId: string;
      keyGeneration: number;
      kdfMemoryMib: number;
      /** Whether this browser already holds the same vault, another one, or none. */
      relation: "same" | "different" | "none";
    },
  ];
  /** Replace everything in this browser with the contents of a backup. */
  backupRestore: [
    { container: Uint8Array; passphrase: Uint8Array },
    { records: number; files: number; createdAt: number },
  ];

  // ---- devices (Part III §4) ----
  deviceState: [
    void,
    {
      me: { signPub: string; fingerprint: string; name: string };
      standing: RosterRow["standing"] | "unknown";
      roster: RosterRow[];
      signedIn: boolean;
    },
  ];
  setDeviceName: [{ name: string }, void];
  enrolStart: [void, { id: string }];
  enrolPoll: [void, { status: string; sas: string | null }];
  enrolments: [void, Array<{ id: string; platform: string; createdAt: string; status: string; fingerprint: string }>];
  enrolClaim: [{ id: string }, { sas: string }];
  enrolApprove: [{ id: string }, void];
  enrolReject: [{ id: string }, void];
  revokeDevice: [{ pubkey: string; guardian: boolean }, void];

  // ---- guardians, vault side (Part IX) ----
  pairOpen: [void, { code: string }];
  pairPoll: [void, { status: string; sas: string | null }];
  pairConfirm: [{ name: string }, void];
  pairCancel: [void, void];
  guardItem: [{ id: string; dual: boolean; allowSingle: boolean }, void];
  /**
   * Ask a guardian to open a guarded item. Resolves with the secret once a
   * guardian approves; `revealStatus` events report progress meanwhile, including
   * the two digits the person must type on the guardian.
   */
  guardedReveal: [{ id: string; mode: "open" | "unguard" }, { password: string; notes: string }];
  guardianSummary: [void, { guardians: number; guarded: number; needingRecoveryRewrap: number }];
  /** Website: seal the vault for this tab, so a refresh can reopen it. */
  armResume: [{ tabKey: Uint8Array; slot: string }, void];
  /** Website: reopen after a refresh with this tab's key; null when there is nothing to reopen. */
  resumeTab: [{ tabKey: Uint8Array; slot: string }, UnlockInfo | null];
  /** The open vault, described again for a page that reconnected (extension); null when locked. */
  resume: [void, UnlockInfo | null];
  /** New flow: register the email, then create the vault here, online from the start. */
  signUp: [{ email: string; passphrase: Uint8Array; profile: KdfProfile }, UnlockInfo];
  /** Forget the old online copy so a new one can be made; needs the main password. */
  startNewOnlineCopy: [{ passphrase: Uint8Array }, void];
  /** After a sign-in on a website: save, update, or say nothing (logins.ts). */
  loginDecide: [{ url: string; username: string; password: string }, SaveDecision];
  /** Save a login caught on a website; with updateId, give that item the new password. */
  loginSave: [{ url: string; username: string; password: string; updateId?: string }, { id: string; revision: number }];
  /** Saved logins that may be filled on this page, and a lookalike warning. No passwords. */
  loginMatches: [
    { url: string },
    { matches: Array<{ id: string; title: string; username: string; guarded: boolean }>; lookalike: string | null },
  ];
  /** One login to fill into a page; the site is re-checked and the presence rule applies. */
  loginFill: [{ id: string; url: string }, { username: string; password: string }];
  /** Weak and reused passwords — verdicts only, never a password. */
  passwordHealth: [
    void,
    {
      checked: number;
      strong: number;
      weak: Array<{ id: string; title: string; reason: string }>;
      reused: Array<{ ids: string[]; titles: string[] }>;
      guardedSkipped: number;
    },
  ];
  downgradeWithRecovery: [
    { words: string; passphrase: Uint8Array },
    { count: number; guardiansRemoved: number; words: string; keyGeneration: number },
  ];

  // ---- guardian mode: a browser that guards and holds no vault ----
  guardianStatus: [
    void,
    {
      exists: boolean;
      name: string;
      fingerprint: string;
      paired: boolean;
      pairedAt: number | null;
      lockedOut: boolean;
      log: Array<{ at: number; requestId: string; item: string; device: string; outcome: string }>;
      signedIn: boolean;
    },
  ];
  guardianCreate: [{ name: string }, void];
  guardianRedeem: [{ code: string }, { sas: string }];
  guardianConfirm: [{ matches: boolean }, void];
  guardianInbox: [void, { requests: GuardianRequest[]; lockedOut: boolean; rejected: number }];
  guardianDecide: [{ requestId: string; approve: boolean; digits: string }, void];
  guardianClearLockout: [void, void];

  // ---- presence gate and plaintext export ----
  setPresencePolicy: [{ policy: PresencePolicy }, void];
  presenceConfirm: [{ passphrase: Uint8Array }, { ok: boolean }];
  /** Finish a sign-in that asked for a second step (TWO_FACTOR_REQUIRED). */
  signInSecondStep: [{ code: string }, { usedRecoveryCode: boolean; opened: UnlockInfo | null }];
  accountTwoFactorStatus: [void, { enabled: boolean; recoveryCodesLeft: number }];
  accountTwoFactorSetup: [void, { secret: string; uri: string }];
  accountTwoFactorEnable: [{ code: string }, { recoveryCodes: string[] }];
  accountTwoFactorDisable: [{ code: string }, void];
  /** Which ways to confirm it is you are set up on this device. */
  presenceMethods: [void, { biometric: boolean; authenticator: boolean; biometricPossible: boolean; gateEnabled: boolean }];
  biometricRegisterBegin: [void, { challenge: string; userId: string; rpId: string }];
  biometricRegisterFinish: [
    { credentialId: string; clientDataJSON: string; authenticatorData: string; publicKey: string; alg: number },
    void,
  ];
  biometricConfirmBegin: [void, { challenge: string; credentialId: string; rpId: string }];
  biometricConfirmFinish: [{ credentialId: string; clientDataJSON: string; authenticatorData: string; signature: string }, { ok: true }];
  authenticatorSetupBegin: [void, { uri: string; secret: string }];
  authenticatorSetupFinish: [{ code: string }, void];
  authenticatorConfirm: [{ code: string }, { ok: true }];
  presenceMethodRemove: [{ kind: "biometric" | "authenticator" }, void];
  exportPlaintext: [{ passphrase: Uint8Array; phrase: string }, { json: string; count: number; guarded: number }];
  attentionState: [
    void,
    {
      guardianRequests: number;
      deviceEnrolments: number;
      /** Devices this device added automatically — shown as "New device added". */
      newDevices: Array<{ name: string; platform: string; at: number }>;
    },
  ];
  dismissNewDevices: [void, void];

  /** Check a recovery key against the server's copy of the vault. */
  recoverCheck: [{ words: string }, { ok: true }];
  /** Complete a recovery: new passphrase, forced rotation, new recovery key. */
  recoverComplete: [
    { words: string; passphrase: Uint8Array },
    { words: string; keyGeneration: number; records: number },
  ];
  storageStatus: [void, { persistent: boolean; reason: string | null }];
  storageRetry: [void, { persistent: boolean; reason: string | null }];
  storageRepair: [void, { persistent: boolean; reason: string | null }];
  wipe: [void, void];
}

export type Method = keyof Api;

export interface Request<M extends Method = Method> {
  rid: number;
  method: M;
  params: Api[M][0];
}

export type Response =
  | { rid: number; ok: true; result: unknown }
  | { rid: number; ok: false; error: string };

/**
 * Worker-initiated messages, sent without a request. These carry no secret
 * material — only the fact that the vault locked, or that it is about to.
 */
export type Event =
  | { event: "locked"; reason: LockReason }
  | { event: "lockWarning"; msRemaining: number }
  /** Progress of a guarded reveal. Carries the digits to show — never a secret. */
  | { event: "revealStatus"; status: RevealStatus }
  /** A sync brought in changes from another device: lists on screen should be read again. */
  | { event: "changed" }
  /** The vault was opened somewhere else (the extension's login card): a locked screen should open too. */
  | { event: "unlocked" };

export function isEvent(m: Response | Event): m is Event {
  return "event" in m;
}
