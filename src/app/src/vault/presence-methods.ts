// Ways to confirm it is you (Tier A presence gate, Part IX §2), in the worker.
//
// Three ways, any one of which opens the gate for its grace window:
//   * the master passphrase — always available, the fallback for everything;
//   * face or fingerprint — this device's own biometric, through WebAuthn;
//   * a six-digit code from an authenticator app on the person's phone.
//
// The second and third are kept per device, sealed under the vault's guard key
// (core: seal_local_setting), so a copy of the browser's storage reveals no
// authenticator secret and a swapped-in public key simply fails to open.
//
// They confirm presence only. They never unlock the vault, never stand in for
// the passphrase when something lasting is granted (approving a device, adding
// a guardian, changing keys), and are never sent off this device.

import type { VaultHandle } from "../core-pkg/sns_vault_core";
import * as integrity from "./integrity";
import { base32Decode, base32Encode, matchStep, newSecret, otpauthUri } from "./totp";
import {
  type AssertionInput,
  b64uEncode,
  type Expected,
  type Registered,
  type RegistrationInput,
  verifyAssertion,
  verifyRegistration,
} from "./webauthn-verify";

const LABEL_WEBAUTHN = "presence.webauthn";
const LABEL_TOTP = "presence.totp";

/** A WebAuthn challenge is good for one attempt within this long. */
const CHALLENGE_TTL_MS = 2 * 60_000;

/** After this many wrong authenticator codes in a row, wait before the next. */
const TOTP_FREE_ATTEMPTS = 5;

interface TotpStored {
  secret: string; // base32
  lastStep: number;
}

export interface MethodsStatus {
  biometric: boolean;
  authenticator: boolean;
  /** WebAuthn works only on a real domain or localhost — not a bare IP address. */
  biometricPossible: boolean;
}

// ---------------------------------------------------------------- helpers

function expected(challenge: string): Expected {
  return { challenge, origin: self.location.origin, rpId: self.location.hostname };
}

function rpIdUsable(): boolean {
  const host = self.location.hostname;
  // WebAuthn refuses IP addresses as a relying-party id.
  return !/^\d{1,3}(\.\d{1,3}){3}$/.test(host) && !host.includes(":");
}

async function readSealed<T>(v: VaultHandle, label: string): Promise<T | null> {
  const sealed = await integrity.localSetting(label);
  if (!sealed) return null;
  try {
    return JSON.parse(new TextDecoder().decode(v.openLocalSetting(label, sealed))) as T;
  } catch {
    // Will not open: altered, or written by another vault. Treat as not set up.
    return null;
  }
}

async function writeSealed(v: VaultHandle, label: string, value: unknown | null): Promise<void> {
  if (value === null) {
    await integrity.setLocalSetting(label, null);
    return;
  }
  const bytes = new TextEncoder().encode(JSON.stringify(value));
  await integrity.setLocalSetting(label, v.sealLocalSetting(label, bytes));
}

// ------------------------------------------------------------------ status

export async function status(v: VaultHandle): Promise<MethodsStatus> {
  return {
    biometric: (await readSealed<Registered>(v, LABEL_WEBAUTHN)) !== null,
    authenticator: (await readSealed<TotpStored>(v, LABEL_TOTP)) !== null,
    biometricPossible: rpIdUsable(),
  };
}

// ------------------------------------------------- face / fingerprint (WebAuthn)

let pendingChallenge: { value: string; purpose: "register" | "confirm"; at: number } | null = null;

function issueChallenge(purpose: "register" | "confirm"): string {
  const value = b64uEncode(crypto.getRandomValues(new Uint8Array(32)));
  pendingChallenge = { value, purpose, at: Date.now() };
  return value;
}

/** Spend the outstanding challenge. One use, whatever the outcome. */
function takeChallenge(purpose: "register" | "confirm"): string {
  const c = pendingChallenge;
  pendingChallenge = null;
  if (!c || c.purpose !== purpose || Date.now() - c.at > CHALLENGE_TTL_MS) {
    throw new Error("that request has expired — try again");
  }
  return c.value;
}

export function biometricRegisterBegin(vaultId: string): { challenge: string; userId: string; rpId: string } {
  if (!rpIdUsable()) throw new Error("face and fingerprint need the vault to be opened at a web address, not a bare IP address");
  return {
    challenge: issueChallenge("register"),
    // A per-vault handle so this credential is not confused with any other.
    userId: b64uEncode(new TextEncoder().encode(`sns-vault:${vaultId}`).slice(0, 64)),
    rpId: self.location.hostname,
  };
}

export async function biometricRegisterFinish(v: VaultHandle, input: RegistrationInput): Promise<void> {
  const challenge = takeChallenge("register");
  const registered = await verifyRegistration(input, expected(challenge));
  await writeSealed(v, LABEL_WEBAUTHN, registered);
}

export async function biometricConfirmBegin(v: VaultHandle): Promise<{ challenge: string; credentialId: string; rpId: string }> {
  const reg = await readSealed<Registered>(v, LABEL_WEBAUTHN);
  if (!reg) throw new Error("face or fingerprint is not set up on this device");
  return { challenge: issueChallenge("confirm"), credentialId: reg.credentialId, rpId: self.location.hostname };
}

/** True when the person was verified; the caller then opens the gate. */
export async function biometricConfirmFinish(v: VaultHandle, input: AssertionInput): Promise<void> {
  const challenge = takeChallenge("confirm");
  const reg = await readSealed<Registered>(v, LABEL_WEBAUTHN);
  if (!reg) throw new Error("face or fingerprint is not set up on this device");
  const signCount = await verifyAssertion(input, reg, expected(challenge));
  if (signCount !== reg.signCount) await writeSealed(v, LABEL_WEBAUTHN, { ...reg, signCount });
}

export async function biometricRemove(v: VaultHandle): Promise<void> {
  await writeSealed(v, LABEL_WEBAUTHN, null);
}

// ------------------------------------------------------ authenticator app (TOTP)

let pendingTotp: { secret: Uint8Array; at: number } | null = null;
let totpFailures = 0;
let totpBlockedUntil = 0;

export function authenticatorSetupBegin(account: string): { uri: string; secret: string } {
  const secret = newSecret();
  pendingTotp = { secret, at: Date.now() };
  return { uri: otpauthUri(secret, account), secret: base32Encode(secret) };
}

/** The first code from the app proves it was scanned correctly; only then is it kept. */
export async function authenticatorSetupFinish(v: VaultHandle, code: string): Promise<void> {
  const p = pendingTotp;
  if (!p || Date.now() - p.at > 10 * 60_000) throw new Error("setup took too long — start again");
  const step = await matchStep(p.secret, code, Date.now());
  if (step === null) throw new Error("that code doesn't match — check the app shows SNS Vault, and that your clock is right");
  pendingTotp = null;
  await writeSealed(v, LABEL_TOTP, { secret: base32Encode(p.secret), lastStep: step } satisfies TotpStored);
  p.secret.fill(0);
}

export async function authenticatorConfirm(v: VaultHandle, code: string): Promise<void> {
  const now = Date.now();
  if (now < totpBlockedUntil) {
    throw new Error(`too many wrong codes — wait ${Math.ceil((totpBlockedUntil - now) / 1000)} seconds`);
  }
  const stored = await readSealed<TotpStored>(v, LABEL_TOTP);
  if (!stored) throw new Error("an authenticator app is not set up on this device");
  const secret = base32Decode(stored.secret);
  const step = await matchStep(secret, code, now);
  secret.fill(0);
  if (step === null || step <= stored.lastStep) {
    totpFailures++;
    if (totpFailures >= TOTP_FREE_ATTEMPTS) {
      // 30 s, then 60, 120… capped at 15 minutes: six digits are guessable only
      // if guessing is free.
      totpBlockedUntil = now + Math.min(15 * 60_000, 30_000 * 2 ** (totpFailures - TOTP_FREE_ATTEMPTS));
    }
    throw new Error(step !== null ? "that code was already used — wait for the next one" : "that code doesn't match — try the newest one");
  }
  totpFailures = 0;
  await writeSealed(v, LABEL_TOTP, { ...stored, lastStep: step });
}

export async function authenticatorRemove(v: VaultHandle): Promise<void> {
  await writeSealed(v, LABEL_TOTP, null);
}

/** Forget everything in memory — on lock. */
export function reset(): void {
  pendingChallenge = null;
  if (pendingTotp) pendingTotp.secret.fill(0);
  pendingTotp = null;
}

