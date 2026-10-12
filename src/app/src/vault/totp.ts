// Authenticator-app codes (RFC 6238 TOTP: HMAC-SHA1, 30-second steps, six
// digits) — the settings Google Authenticator, Microsoft Authenticator, Authy
// and 1Password all accept without asking anything.
//
// Used only as a way to confirm it is you before a password is shown or a
// document opened (the Tier A presence gate). It never unlocks the vault and
// is never sent anywhere: the secret lives sealed beside the vault on this
// device and in the person's authenticator app, and the code is checked here.

const STEP_SECONDS = 30;
const DIGITS = 6;
/** One step either side, for clocks that disagree by up to about 30 seconds. */
const WINDOW = 1;

const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Encode(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += BASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(text: string): Uint8Array {
  const clean = text.toUpperCase().replace(/[\s=-]/g, "");
  const out: number[] = [];
  let bits = 0;
  let value = 0;
  for (const ch of clean) {
    const i = BASE32.indexOf(ch);
    if (i < 0) throw new Error("not a valid authenticator secret");
    value = (value << 5) | i;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Uint8Array.from(out);
}

/** A fresh 160-bit secret — the size RFC 4226 recommends for HMAC-SHA1. */
export function newSecret(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(20));
}

/** The code for one 30-second step. */
export async function codeAt(secret: Uint8Array, counter: number): Promise<string> {
  const key = await crypto.subtle.importKey("raw", secret as BufferSource, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const msg = new Uint8Array(8);
  let c = counter;
  for (let i = 7; i >= 0; i--) {
    msg[i] = c & 0xff;
    c = Math.floor(c / 256);
  }
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg));
  const offset = mac[mac.length - 1]! & 0x0f;
  const bin =
    ((mac[offset]! & 0x7f) << 24) | ((mac[offset + 1]! & 0xff) << 16) | ((mac[offset + 2]! & 0xff) << 8) | (mac[offset + 3]! & 0xff);
  return String(bin % 10 ** DIGITS).padStart(DIGITS, "0");
}

export function stepAt(ms: number): number {
  return Math.floor(ms / 1000 / STEP_SECONDS);
}

/**
 * The step a code belongs to, or null if it matches none in the window.
 *
 * The caller refuses any step at or before the last one accepted, so a code
 * seen over someone's shoulder cannot be used a second time.
 */
export async function matchStep(secret: Uint8Array, code: string, nowMs: number): Promise<number | null> {
  const digits = code.replace(/\s/g, "");
  if (!/^\d{6}$/.test(digits)) return null;
  const now = stepAt(nowMs);
  let found: number | null = null;
  // Every candidate is computed, so the time taken does not reveal which matched.
  for (let d = -WINDOW; d <= WINDOW; d++) {
    const candidate = await codeAt(secret, now + d);
    if (constantTimeEqual(candidate, digits) && found === null) found = now + d;
  }
  return found;
}

/** The link an authenticator app reads from the QR code. */
export function otpauthUri(secret: Uint8Array, account: string): string {
  const issuer = "SNS Vault";
  const label = encodeURIComponent(`${issuer}:${account}`);
  const params = new URLSearchParams({
    secret: base32Encode(secret),
    issuer,
    algorithm: "SHA1",
    digits: String(DIGITS),
    period: String(STEP_SECONDS),
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
