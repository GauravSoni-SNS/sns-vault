// Two-step sign-in: authenticator-app codes (RFC 6238) and recovery codes.
//
// Everything secret here is either encrypted under a key that is not in the
// database (the authenticator secret) or stored only as a hash (recovery codes,
// sign-in tickets). A copy of the database alone yields neither a working code
// generator nor a usable recovery code.

import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { config } from "./config.js";
import { one, query } from "./db.js";

const STEP_SECONDS = 30;
const WINDOW = 1;
const TICKET_TTL_MS = 5 * 60_000;
export const TICKET_MAX_ATTEMPTS = 5;
const RECOVERY_CODE_COUNT = 10;

const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function base32(bytes) {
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

// ------------------------------------------------------------ secret at rest

let wrapKey = null;

/**
 * The key that encrypts authenticator secrets. In production it comes from the
 * environment, so it is not in the database it protects. In development, with
 * no key configured, one is generated and kept in server_secrets — convenient,
 * and explicitly not a production arrangement (config refuses to start).
 */
async function key() {
  if (wrapKey) return wrapKey;
  if (config.twoFactor.wrapKey) {
    wrapKey = config.twoFactor.wrapKey;
    return wrapKey;
  }
  await query(
    `INSERT INTO server_secrets (name, secret) VALUES ('totp_wrap_dev', $1) ON CONFLICT (name) DO NOTHING`,
    [randomBytes(32)],
  );
  const row = await one(`SELECT secret FROM server_secrets WHERE name = 'totp_wrap_dev'`);
  wrapKey = row.secret;
  return wrapKey;
}

async function seal(userId, secret) {
  const nonce = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", await key(), nonce);
  c.setAAD(Buffer.from(`sns-totp:${userId}`));
  const ct = Buffer.concat([c.update(secret), c.final()]);
  return Buffer.concat([nonce, ct, c.getAuthTag()]);
}

async function open(userId, sealed) {
  const nonce = sealed.subarray(0, 12);
  const tag = sealed.subarray(sealed.length - 16);
  const ct = sealed.subarray(12, sealed.length - 16);
  const d = createDecipheriv("aes-256-gcm", await key(), nonce);
  d.setAAD(Buffer.from(`sns-totp:${userId}`));
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ct), d.final()]);
}

// ---------------------------------------------------------------- TOTP codes

function codeAt(secret, step) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(step));
  const mac = createHmac("sha1", secret).update(msg).digest();
  const o = mac[mac.length - 1] & 0x0f;
  const n = ((mac[o] & 0x7f) << 24) | (mac[o + 1] << 16) | (mac[o + 2] << 8) | mac[o + 3];
  return String(n % 1_000_000).padStart(6, "0");
}

/** The step a code belongs to (±1 step), or null. Every candidate is computed: no early exit. */
function matchStep(secret, code, nowMs = Date.now()) {
  const digits = String(code).replace(/\s/g, "");
  if (!/^\d{6}$/.test(digits)) return null;
  const now = Math.floor(nowMs / 1000 / STEP_SECONDS);
  let found = null;
  for (let d = -WINDOW; d <= WINDOW; d++) {
    const a = Buffer.from(codeAt(secret, now + d));
    if (timingSafeEqual(a, Buffer.from(digits)) && found === null) found = now + d;
  }
  return found;
}

// ------------------------------------------------------------ recovery codes

const hashCode = (code) => createHash("sha256").update(`sns-recovery:${code.replace(/[\s-]/g, "").toUpperCase()}`).digest();

function newRecoveryCode() {
  const raw = base32(randomBytes(8)).slice(0, 10); // 50 bits
  return `${raw.slice(0, 5)}-${raw.slice(5)}`;
}

// ------------------------------------------------------------------- account

export async function status(userId) {
  const row = await one(`SELECT enabled_at FROM account_two_factor WHERE user_id = $1`, [userId]);
  const left = await one(
    `SELECT count(*)::int AS n FROM account_recovery_codes WHERE user_id = $1 AND used_at IS NULL`,
    [userId],
  );
  return { enabled: Boolean(row?.enabled_at), recoveryCodesLeft: left?.n ?? 0 };
}

export async function isEnabled(userId) {
  const row = await one(`SELECT 1 FROM account_two_factor WHERE user_id = $1 AND enabled_at IS NOT NULL`, [userId]);
  return row !== null;
}

/** Start setup: a fresh secret, pending until a first code confirms it. */
export async function beginSetup(userId) {
  if (await isEnabled(userId)) throw Object.assign(new Error("two-step sign-in is already on"), { statusCode: 409 });
  const secret = randomBytes(20);
  await query(
    `INSERT INTO account_two_factor (user_id, secret_enc, last_step, enabled_at)
     VALUES ($1, $2, 0, NULL)
     ON CONFLICT (user_id) DO UPDATE SET secret_enc = EXCLUDED.secret_enc, last_step = 0, enabled_at = NULL`,
    [userId, await seal(userId, secret)],
  );
  const b32 = base32(secret);
  const params = new URLSearchParams({ secret: b32, issuer: "SNS Vault", algorithm: "SHA1", digits: "6", period: "30" });
  return { secret: b32, uri: `otpauth://totp/${encodeURIComponent("SNS Vault:Account")}?${params}` };
}

/** Confirm setup with a first code. Returns the recovery codes — shown once, never again. */
export async function confirmSetup(userId, code) {
  const row = await one(`SELECT secret_enc, enabled_at FROM account_two_factor WHERE user_id = $1`, [userId]);
  if (!row || row.enabled_at) throw Object.assign(new Error("start setup again"), { statusCode: 409 });
  const step = matchStep(await open(userId, row.secret_enc), code);
  if (step === null) throw Object.assign(new Error("that code doesn't match"), { statusCode: 400 });
  await query(`UPDATE account_two_factor SET enabled_at = now(), last_step = $2 WHERE user_id = $1`, [userId, step]);
  return replaceRecoveryCodes(userId);
}

async function replaceRecoveryCodes(userId) {
  await query(`DELETE FROM account_recovery_codes WHERE user_id = $1`, [userId]);
  const codes = [];
  for (let i = 0; i < RECOVERY_CODE_COUNT; i++) {
    const code = newRecoveryCode();
    codes.push(code);
    await query(`INSERT INTO account_recovery_codes (id, user_id, code_hash) VALUES ($1, $2, $3)`, [
      randomUUID(),
      userId,
      hashCode(code),
    ]);
  }
  return codes;
}

/**
 * Check a six-digit code or a recovery code for an account with two-step on.
 * A code's step must be newer than the last one accepted; a recovery code is
 * spent on use. Returns which kind matched, or null.
 */
export async function checkSecondFactor(userId, input) {
  const text = String(input ?? "").trim();
  const row = await one(`SELECT secret_enc, last_step FROM account_two_factor WHERE user_id = $1 AND enabled_at IS NOT NULL`, [userId]);
  if (!row) return null;
  if (/^\d{3}\s?\d{3}$/.test(text)) {
    const step = matchStep(await open(userId, row.secret_enc), text);
    if (step === null || step <= Number(row.last_step)) return null;
    // Conditional update: two requests racing with the same code cannot both win.
    const r = await query(`UPDATE account_two_factor SET last_step = $2 WHERE user_id = $1 AND last_step < $2`, [userId, step]);
    return r.rowCount === 1 ? "code" : null;
  }
  const r = await query(
    `UPDATE account_recovery_codes SET used_at = now()
      WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL`,
    [userId, hashCode(text)],
  );
  return r.rowCount === 1 ? "recovery" : null;
}

export async function disable(userId) {
  await query(`DELETE FROM account_two_factor WHERE user_id = $1`, [userId]);
  await query(`DELETE FROM account_recovery_codes WHERE user_id = $1`, [userId]);
  await query(`DELETE FROM two_factor_tickets WHERE user_id = $1`, [userId]);
}

// ------------------------------------------------------------- sign-in ticket

const hashTicket = (t) => createHash("sha256").update(t).digest();

/** The passphrase step passed: hand back a ticket, not a session. */
export async function issueTicket(userId) {
  const token = randomBytes(32).toString("base64url");
  await query(
    `INSERT INTO two_factor_tickets (id, user_id, token_hash, expires_at)
     VALUES ($1, $2, $3, now() + ($4 || ' milliseconds')::interval)`,
    [randomUUID(), userId, hashTicket(token), String(TICKET_TTL_MS)],
  );
  return token;
}

/**
 * Spend a ticket with a code. Returns the user id on success. Every attempt
 * counts against the ticket; after the last one it is dead and the person must
 * start sign-in again (which costs them the slow passphrase step, and an
 * attacker an Argon2id guess).
 */
export async function redeemTicket(token, code) {
  const t = await one(
    `UPDATE two_factor_tickets SET attempts = attempts + 1
      WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now() AND attempts < $2
      RETURNING id, user_id`,
    [hashTicket(String(token ?? "")), TICKET_MAX_ATTEMPTS],
  );
  if (!t) return { ok: false, reason: "expired" };
  const kind = await checkSecondFactor(t.user_id, code);
  if (!kind) return { ok: false, reason: "wrong", userId: t.user_id };
  await query(`UPDATE two_factor_tickets SET used_at = now() WHERE id = $1`, [t.id]);
  return { ok: true, userId: t.user_id, kind };
}
