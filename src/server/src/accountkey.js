// Account identity keys: authenticating without a passkey (Part III §1b).
//
// The client derives an Ed25519 key from the master passphrase and the salt this
// module issues, and signs a challenge with it. What arrives here is a public key
// and a signature. What never arrives is the passphrase, anything derived from it
// that could be checked without the salt, or any private key.
//
// The rule from auth.js holds unchanged: proving who you are does not unlock
// anything. A successful sign-in yields a session, and a session yields
// ciphertext.

import { createHmac, createPublicKey, randomBytes, randomUUID, timingSafeEqual, verify } from "node:crypto";
import { audit } from "./audit.js";
import { config } from "./config.js";
import { one, query } from "./db.js";

const CHALLENGE_TTL_MS = 5 * 60_000;
const CHALLENGE_LEN = 32;
const SALT_LEN = 16;
const PUBLIC_KEY_LEN = 32;
const SIGNATURE_LEN = 64;

/** Must match `SIGN_DOMAIN` in core/src/identity.rs, byte for byte. */
const SIGN_DOMAIN = Buffer.from("sns_vault/v1/account-auth\0", "latin1");
const PURPOSE_BYTE = { key_register: 1, key_login: 2 };

/** DER prefix for an Ed25519 SubjectPublicKeyInfo carrying a raw 32-byte key. */
const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

/**
 * A valid Ed25519 public key used only to burn the same work on a sign-in for an
 * account that does not exist. It is the standard basepoint-derived key for the
 * all-ones scalar region — any point on the curve does, as long as verification
 * actually runs and always fails.
 */
const DUMMY_PUBLIC_KEY = Buffer.from(
  "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
  "hex",
);

function fail(status, message) {
  return Object.assign(new Error(message), { statusCode: status });
}

/** Uniform refusal. Wrong passphrase, unknown label and wrong label all land here. */
function refused() {
  return fail(401, "authentication failed");
}

/**
 * Case-fold and validate a label.
 *
 * Folding happens before anything else so that one account cannot be reached by
 * two spellings, and the character set is narrow so a label cannot be dressed up
 * to look like another one.
 */
export function normalizeLabel(raw) {
  if (typeof raw !== "string") throw fail(400, "invalid account name");
  const label = raw.trim().toLowerCase();
  // An email address (the sign-in name since 2026-10-13), or an older account
  // name made before that. 64 bytes at most: the core signs it with a one-byte length.
  const legacyName = /^[a-z0-9][a-z0-9._-]{2,63}$/;
  const email = /^[a-z0-9][a-z0-9._%+-]*@[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/;
  if (label.length > 64 || !(legacyName.test(label) || email.test(label))) {
    throw fail(400, "use your email address (64 characters at most)");
  }
  return label;
}

/**
 * The stable secret behind the decoy salt. Read once, created if absent.
 *
 * Created with `ON CONFLICT DO NOTHING` and re-read, so two API processes
 * starting at the same moment cannot end up with different ideas of it.
 */
let decoySecret = null;
async function secret() {
  if (decoySecret) return decoySecret;
  await query(
    `INSERT INTO server_secrets (name, secret) VALUES ('account_decoy_salt', $1) ON CONFLICT (name) DO NOTHING`,
    [randomBytes(32)],
  );
  const row = await one(`SELECT secret FROM server_secrets WHERE name = 'account_decoy_salt'`);
  if (!row) throw new Error("server secret missing");
  decoySecret = Buffer.from(row.secret);
  return decoySecret;
}

/**
 * The salt returned for a label that has no account.
 *
 * It must look exactly like a real one and must not change, or the response
 * becomes an oracle for which accounts exist. Deriving it from a server-held key
 * gives both properties without storing a row for every label ever guessed.
 */
async function decoySalt(label) {
  return createHmac("sha256", await secret()).update(label).digest().subarray(0, SALT_LEN);
}

/** The exact bytes the client signed. Rebuilt here rather than trusted. */
function signingMessage(purpose, label, challenge) {
  const name = Buffer.from(label, "utf8");
  if (name.length === 0 || name.length > 64) throw refused();
  return Buffer.concat([SIGN_DOMAIN, Buffer.from([PURPOSE_BYTE[purpose], name.length]), name, challenge]);
}

function verifySignature(publicKey, purpose, label, challenge, signature) {
  if (publicKey.length !== PUBLIC_KEY_LEN || signature.length !== SIGNATURE_LEN) return false;
  let key;
  try {
    key = createPublicKey({
      key: Buffer.concat([SPKI_PREFIX, publicKey]),
      format: "der",
      type: "spki",
    });
  } catch {
    return false;
  }
  try {
    return verify(null, signingMessage(purpose, label, challenge), key, signature);
  } catch {
    return false;
  }
}

async function mintChallenge(purpose, label, salt) {
  const id = randomUUID();
  const challenge = randomBytes(CHALLENGE_LEN);
  await query(
    `INSERT INTO auth_challenges (id, user_id, challenge, purpose, label, salt, expires_at)
     VALUES ($1, NULL, $2, $3, $4, $5, now() + ($6 || ' milliseconds')::interval)`,
    [id, challenge, purpose, label, salt, String(CHALLENGE_TTL_MS)],
  );
  return { challengeId: id, challenge };
}

/** Single use, unexpired, and for the purpose and label it was minted for. */
async function takeChallenge(id, purpose, label) {
  const row = await one(
    `UPDATE auth_challenges SET consumed_at = now()
      WHERE id = $1 AND purpose = $2 AND label = $3 AND consumed_at IS NULL AND expires_at > now()
      RETURNING challenge, salt`,
    [id, purpose, label],
  );
  return row;
}

/**
 * Start a ceremony. The response is the same shape whether or not the account
 * exists, and for a login on an unknown label the salt is a decoy — so a caller
 * learns nothing here that they could not learn by guessing the passphrase.
 */
export async function beginAccountKey({ label, purpose }) {
  if (purpose !== "key_register" && purpose !== "key_login") throw fail(400, "unknown purpose");
  const existing = await one(`SELECT salt, kdf_mem_kib, kdf_iterations, kdf_parallelism FROM account_keys WHERE label = $1`, [label]);

  // Registration always derives under a fresh salt and the current parameters.
  // Login must reproduce whatever the account was created with.
  const kdf =
    purpose === "key_login" && existing
      ? { memKib: existing.kdf_mem_kib, iterations: existing.kdf_iterations, parallelism: existing.kdf_parallelism }
      : config.accountKey.kdf;

  const salt =
    purpose === "key_register"
      ? randomBytes(SALT_LEN)
      : existing
        ? Buffer.from(existing.salt)
        : await decoySalt(label);

  const { challengeId, challenge } = await mintChallenge(purpose, label, salt);
  return {
    challengeId,
    challenge: challenge.toString("base64"),
    salt: salt.toString("base64"),
    kdf,
  };
}

/**
 * Finish a registration.
 *
 * The signature is checked before the account is created: an unsigned public key
 * is just a number someone sent us, and registering one would let an attacker
 * squat labels they cannot use.
 */
export async function finishAccountKeyRegister({ challengeId, label, publicKey, signature, ipPrefix, userAgentClass }) {
  const row = await takeChallenge(challengeId, "key_register", label);
  if (!row) throw fail(400, "this registration expired — start again");

  const challenge = Buffer.from(row.challenge);
  if (!verifySignature(publicKey, "key_register", label, challenge, signature)) {
    throw fail(400, "registration failed");
  }

  const userId = randomUUID();
  try {
    await query(`INSERT INTO users (id) VALUES ($1)`, [userId]);
    await query(
      `INSERT INTO account_keys (id, user_id, label, public_key, salt, kdf_mem_kib, kdf_iterations, kdf_parallelism)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
      [
        randomUUID(),
        userId,
        label,
        publicKey,
        Buffer.from(row.salt),
        config.accountKey.kdf.memKib,
        config.accountKey.kdf.iterations,
        config.accountKey.kdf.parallelism,
      ],
    );
  } catch (e) {
    await query(`DELETE FROM users WHERE id = $1`, [userId]).catch(() => {});
    // 23505: unique_violation on the label.
    if (e.code === "23505") throw fail(409, "that account name is already taken");
    throw e;
  }

  await audit(userId, null, "account_key.registered", ipPrefix, userAgentClass);
  return { userId };
}

/**
 * Finish a sign-in.
 *
 * Every failure path returns the same 401 with the same message: an unknown
 * label and a wrong passphrase are indistinguishable from outside.
 */
export async function finishAccountKeyLogin({ challengeId, label, signature, ipPrefix, userAgentClass }) {
  const row = await takeChallenge(challengeId, "key_login", label);
  if (!row) throw fail(400, "this sign-in expired — start again");

  const account = await one(
    `SELECT k.id, k.user_id, k.public_key, u.status FROM account_keys k
       JOIN users u ON u.id = k.user_id
      WHERE k.label = $1`,
    [label],
  );
  if (!account || account.status !== "active") {
    // Do the verification anyway, against a key nothing can produce a signature
    // for. Returning here without it would make an unknown account measurably
    // faster to reject than a wrong passphrase — which would hand back exactly
    // the account-existence oracle the decoy salt above exists to deny.
    verifySignature(DUMMY_PUBLIC_KEY, "key_login", label, Buffer.from(row.challenge), signature);
    throw refused();
  }

  const challenge = Buffer.from(row.challenge);
  if (!verifySignature(Buffer.from(account.public_key), "key_login", label, challenge, signature)) {
    await audit(account.user_id, null, "auth.failure", ipPrefix, userAgentClass);
    throw refused();
  }

  // The salt in the challenge is the one the client derived under. If it is not
  // the account's own salt, the derivation was against a different secret and the
  // signature could not have verified — checked anyway, because a silent
  // mismatch here would mean the ceremony was not the one we think it was.
  const stored = await one(`SELECT salt FROM account_keys WHERE id = $1`, [account.id]);
  const a = Buffer.from(stored.salt);
  const b = Buffer.from(row.salt ?? []);
  if (a.length !== b.length || !timingSafeEqual(a, b)) throw refused();

  await query(`UPDATE account_keys SET last_used_at = now() WHERE id = $1`, [account.id]);
  await audit(account.user_id, null, "auth.success", ipPrefix, userAgentClass);
  return { userId: account.user_id };
}
