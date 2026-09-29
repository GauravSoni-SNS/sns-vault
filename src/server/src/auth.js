// Account authentication: WebAuthn passkeys and opaque server-side sessions.
//
// Two rules from master spec Part III §1 that this file exists to enforce:
//
//   1. Authenticating to the server proves WHO is talking to it. It does not
//      unlock the vault and never yields a key — a stolen session gets
//      ciphertext and nothing else.
//   2. Sessions are opaque server-side records. No JWT carries authorization
//      state, so revocation is immediate and complete.

import { createHash, randomBytes, randomUUID } from "node:crypto";
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";
import { config } from "./config.js";
import { audit } from "./audit.js";
import { one, query } from "./db.js";

const CHALLENGE_TTL_MS = 2 * 60_000;

/** The token is returned to the client once; only its hash is stored. */
function hashToken(token) {
  return createHash("sha256").update(token).digest();
}

async function newChallenge(userId, purpose, challenge) {
  const id = randomUUID();
  await query(
    `INSERT INTO auth_challenges (id, user_id, challenge, purpose, expires_at)
     VALUES ($1, $2, $3, $4, now() + ($5 || ' milliseconds')::interval)`,
    [id, userId, Buffer.from(challenge), purpose, String(CHALLENGE_TTL_MS)],
  );
  return id;
}

/** Consume a challenge: single use, and only before it expires. */
async function takeChallenge(id, purpose) {
  const row = await one(
    `UPDATE auth_challenges SET consumed_at = now()
      WHERE id = $1 AND purpose = $2 AND consumed_at IS NULL AND expires_at > now()
      RETURNING challenge, user_id`,
    [id, purpose],
  );
  return row;
}

export async function beginRegistration(handle) {
  // One account per handle. The handle is an opaque label, not an email.
  const existing = await one(`SELECT id FROM users WHERE id::text = $1`, [handle ?? ""]);
  const userId = existing?.id ?? randomUUID();
  if (!existing) {
    await query(`INSERT INTO users (id) VALUES ($1) ON CONFLICT DO NOTHING`, [userId]);
    await query(`INSERT INTO vault_cursor (vault_id, counter) SELECT $1, 0 WHERE false`, [userId]);
  }

  const options = await generateRegistrationOptions({
    rpName: config.webauthn.rpName,
    rpID: config.webauthn.rpId,
    userID: Buffer.from(userId.replace(/-/g, ""), "hex"),
    userName: `vault-${userId.slice(0, 8)}`,
    attestationType: "none",
    authenticatorSelection: {
      residentKey: "required",
      userVerification: "required",
    },
  });

  const challengeId = await newChallenge(userId, "register", Buffer.from(options.challenge, "base64url"));
  return { userId, challengeId, options };
}

export async function finishRegistration({ challengeId, response }) {
  const row = await takeChallenge(challengeId, "register");
  if (!row) throw Object.assign(new Error("challenge expired"), { statusCode: 400 });

  const verification = await verifyRegistrationResponse({
    response,
    expectedChallenge: Buffer.from(row.challenge).toString("base64url"),
    expectedOrigin: config.webauthn.origin,
    expectedRPID: config.webauthn.rpId,
    requireUserVerification: true,
  });
  if (!verification.verified || !verification.registrationInfo) {
    throw Object.assign(new Error("registration failed"), { statusCode: 400 });
  }

  const { credential } = verification.registrationInfo;
  await query(
    `INSERT INTO authenticators (id, user_id, credential_id, public_key, sign_count, transports)
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [
      randomUUID(),
      row.user_id,
      Buffer.from(credential.id, "base64url"),
      Buffer.from(credential.publicKey),
      credential.counter,
      response.response?.transports ?? null,
    ],
  );
  return { userId: row.user_id };
}

export async function beginLogin() {
  const options = await generateAuthenticationOptions({
    rpID: config.webauthn.rpId,
    userVerification: "required",
  });
  const challengeId = await newChallenge(null, "login", Buffer.from(options.challenge, "base64url"));
  return { challengeId, options };
}

export async function finishLogin({ challengeId, response, ipPrefix, userAgentClass }) {
  const row = await takeChallenge(challengeId, "login");
  if (!row) throw Object.assign(new Error("challenge expired"), { statusCode: 400 });

  const credentialId = Buffer.from(response.id, "base64url");
  const auth = await one(
    `SELECT a.*, u.status FROM authenticators a
       JOIN users u ON u.id = a.user_id
      WHERE a.credential_id = $1`,
    [credentialId],
  );
  if (!auth || auth.status !== "active") {
    // Uniform failure: no oracle for which credentials exist.
    throw Object.assign(new Error("authentication failed"), { statusCode: 401 });
  }

  let verification;
  try {
    verification = await verifyAuthenticationResponse({
      response,
      expectedChallenge: Buffer.from(row.challenge).toString("base64url"),
      expectedOrigin: config.webauthn.origin,
      expectedRPID: config.webauthn.rpId,
      requireUserVerification: true,
      credential: {
        id: auth.credential_id.toString("base64url"),
        publicKey: new Uint8Array(auth.public_key),
        counter: Number(auth.sign_count),
      },
    });
  } catch {
    await audit(auth.user_id, null, "auth.failure", ipPrefix, userAgentClass);
    throw Object.assign(new Error("authentication failed"), { statusCode: 401 });
  }

  if (!verification.verified) {
    await audit(auth.user_id, null, "auth.failure", ipPrefix, userAgentClass);
    throw Object.assign(new Error("authentication failed"), { statusCode: 401 });
  }

  // A counter that goes backwards suggests a cloned authenticator. Recorded, and
  // the login is refused.
  const newCounter = verification.authenticationInfo.newCounter;
  if (newCounter !== 0 && newCounter <= Number(auth.sign_count) && Number(auth.sign_count) !== 0) {
    await audit(auth.user_id, null, "auth.counter_regression", ipPrefix, userAgentClass);
    throw Object.assign(new Error("authentication failed"), { statusCode: 401 });
  }

  await query(`UPDATE authenticators SET sign_count = $1, last_used_at = now() WHERE id = $2`, [
    newCounter,
    auth.id,
  ]);
  await audit(auth.user_id, null, "auth.success", ipPrefix, userAgentClass);
  return { userId: auth.user_id };
}

/** Issue a fresh session. Called after every authentication and privilege change. */
export async function createSession(userId, deviceId = null) {
  const token = randomBytes(32).toString("base64url");
  const id = randomUUID();
  await query(
    `INSERT INTO sessions (id, user_id, device_id, token_hash, expires_at)
     VALUES ($1, $2, $3, $4, now() + ($5 || ' milliseconds')::interval)`,
    [id, userId, deviceId, hashToken(token), String(config.session.absoluteMs)],
  );
  return { id, token };
}

/**
 * A guardian session: the relay and the public manifest, nothing else.
 *
 * It is bound to one guardian key and can collect only requests addressed to
 * that key. It lives longer and idles longer than a vault session, because a
 * guardian's whole job is to sit and wait — and because what it can reach is
 * so narrow that a stolen one yields sealed blobs addressed to a key the thief
 * does not hold.
 */
export async function createGuardianSession(userId, guardianKey) {
  const token = randomBytes(32).toString("base64url");
  const id = randomUUID();
  await query(
    `INSERT INTO sessions (id, user_id, token_hash, expires_at, scope, guardian_key)
     VALUES ($1, $2, $3, now() + ($4 || ' milliseconds')::interval, 'guardian', $5)`,
    [id, userId, hashToken(token), String(config.session.guardianAbsoluteMs), guardianKey],
  );
  return { id, token };
}

export async function revokeGuardianSessions(userId, guardianKey) {
  await query(
    `UPDATE sessions SET revoked_at = now()
      WHERE user_id = $1 AND guardian_key = $2 AND revoked_at IS NULL`,
    [userId, guardianKey],
  );
}

export async function resolveSession(token) {
  if (typeof token !== "string" || token.length < 20) return null;
  const row = await one(
    `SELECT s.*, u.status FROM sessions s
       JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = $1
        AND s.revoked_at IS NULL
        AND s.expires_at > now()
        AND s.last_seen_at > now() - (
              CASE WHEN s.scope = 'guardian' THEN $3 ELSE $2 END || ' milliseconds')::interval`,
    [hashToken(token), String(config.session.idleMs), String(config.session.guardianIdleMs)],
  );
  if (!row || row.status !== "active") return null;
  await query(`UPDATE sessions SET last_seen_at = now() WHERE id = $1`, [row.id]);
  return {
    sessionId: row.id,
    userId: row.user_id,
    deviceId: row.device_id,
    scope: row.scope,
    guardianKey: row.guardian_key ? Buffer.from(row.guardian_key) : null,
  };
}

export async function revokeSession(sessionId) {
  await query(`UPDATE sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL`, [sessionId]);
}

export async function revokeAllSessions(userId) {
  await query(`UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, [userId]);
}
