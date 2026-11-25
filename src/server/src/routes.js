// The API surface (master spec, Part XIII).
//
// Every route operates on ciphertext and authenticated account context. No route
// accepts plaintext vault data, and no route can return any. The server has no
// key with which it could.

import { createHash, randomBytes, randomUUID } from "node:crypto";
import { z } from "zod";
import {
  beginAccountKey,
  finishAccountKeyLogin,
  finishAccountKeyRegister,
  normalizeLabel,
} from "./accountkey.js";
import { audit, truncateIp, userAgentClass } from "./audit.js";
import {
  beginLogin,
  beginRegistration,
  createGuardianSession,
  createSession,
  finishLogin,
  finishRegistration,
  resolveSession,
  revokeAllSessions,
  revokeGuardianSessions,
  revokeSession,
} from "./auth.js";
import { config } from "./config.js";
import * as twoFactor from "./twofactor.js";
import { bumpCursor, many, one, query, setRequestUser, tx } from "./db.js";
import { accountBucket, consume, ipBucket } from "./ratelimit.js";
import { registerOrgRoutes } from "./orgs.js";
import { registerSharedRoutes } from "./shared.js";

const b64 = z.string().max(16 * 1024 * 1024).regex(/^[A-Za-z0-9+/=_-]*$/, "expected base64");
const uuid = z.string().uuid();

const toBuf = (s) => Buffer.from(s, "base64");
const toB64 = (b) => Buffer.from(b).toString("base64");

/** Uniform "no" for both "not found" and "not yours" — no existence oracle. */
function notFound() {
  return Object.assign(new Error("not found"), { statusCode: 404 });
}

function badRequest(message) {
  return Object.assign(new Error(message), { statusCode: 400 });
}

export async function registerRoutes(app) {
  // ------------------------------------------------------------ context

  app.decorateRequest("auth", null);

  // The browser extension gets its own session cookie. Cookies belong to a host,
  // not to a page, so without this the extension and the website open in the same
  // browser would share one session: signing out of one would sign out the other,
  // and one could act as the other's account. A request from an extension carries
  // its extension origin (always present on a cross-origin fetch), and only origins
  // on ALLOWED_ORIGINS get this far (app.js).
  const EXTENSION_ORIGIN = /^(chrome|moz|safari-web)-extension:\/\//;
  // A GET from an extension with host permission often carries no Origin at all
  // (it skips CORS), so the extension also names itself. That header counts only
  // when there is no Origin: a web page cannot drop its Origin from a fetch, and
  // CORS refuses this header to every web origin (only content-type is allowed),
  // so a page can never pass for the extension. Found 2026-10-14: without this,
  // the extension signed in and every later GET looked signed out.
  const fromExtension = (req) =>
    EXTENSION_ORIGIN.test(req.headers.origin ?? "") || (!req.headers.origin && req.headers["x-sns-client"] === "extension");
  // The desktop app (Tauri) runs at its own address, tauri.localhost — never the
  // same site as this server either. It gets its own cookie, like the extension,
  // for the same reasons; its Origin is always sent (it has no CORS bypass).
  const DESKTOP_ORIGIN = /^https?:\/\/tauri\.localhost$/;
  const fromDesktop = (req) => DESKTOP_ORIGIN.test(req.headers.origin ?? "");
  const cookieNameFor = (req) =>
    fromExtension(req)
      ? `${config.session.cookieName}_ext`
      : fromDesktop(req)
        ? `${config.session.cookieName}_app`
        : config.session.cookieName;
  // The extension is never "the same site" as this server, so a SameSite=Lax
  // cookie is stored but never sent back: the extension signed in and then
  // looked signed out ("this account has no vault"), found 2026-10-14. Its own
  // cookie is SameSite=None (which requires Secure; browsers accept Secure
  // cookies from http://127.0.0.1 and localhost). That opens no cross-site
  // door: the server reads this cookie only on a request whose Origin is an
  // extension on the allow-list, and a web page cannot claim that Origin.
  const cookieAttrsFor = (req) =>
    fromExtension(req) || fromDesktop(req) ? { sameSite: "none", secure: true } : { sameSite: "lax", secure: config.isProduction };

  /** Attach the session, if any. Routes decide whether they require one. */
  app.addHook("preHandler", async (req) => {
    const token = req.cookies?.[cookieNameFor(req)];
    req.auth = token ? await resolveSession(token) : null;
    // From here on, every query in this request runs as this account, and the
    // database refuses rows of any other (row-level security, db/007).
    if (req.auth) setRequestUser(req.auth.userId);
    req.ipPrefix = truncateIp(req.ip);
    req.uaClass = userAgentClass(req.headers["user-agent"]);
  });

  /**
   * A full vault session. This is the default guard and it FAILS CLOSED: a
   * guardian session is refused by every route that uses it, which is every
   * route that can touch the vault header, records or files. Adding a route and
   * forgetting about guardians therefore leaves guardians out, not in.
   */
  const requireAuth = async (req) => {
    if (!req.auth) throw Object.assign(new Error("authentication required"), { statusCode: 401 });
    if (req.auth.scope !== "vault") {
      throw Object.assign(new Error("not available to a guardian"), { statusCode: 403 });
    }
    return req.auth;
  };

  /** A guardian session, and only a guardian session. */
  const requireGuardian = async (req) => {
    if (!req.auth) throw Object.assign(new Error("authentication required"), { statusCode: 401 });
    if (req.auth.scope !== "guardian" || !req.auth.guardianKey) {
      throw Object.assign(new Error("guardian session required"), { statusCode: 403 });
    }
    return req.auth;
  };

  /** Either kind — for the one thing both need: the public, signed manifest. */
  const requireAny = async (req) => {
    if (!req.auth) throw Object.assign(new Error("authentication required"), { statusCode: 401 });
    return req.auth;
  };

  const setSessionCookie = (reply, token) => {
    reply.setCookie(cookieNameFor(reply.request), token, {
      path: "/",
      httpOnly: true,
      ...cookieAttrsFor(reply.request),
      maxAge: Math.floor(config.session.absoluteMs / 1000),
    });
  };

  /** Resolve the caller's vault, or 404. Never trusts a client-supplied vault id. */
  const ownVault = async (userId) => {
    const v = await one(`SELECT * FROM vaults WHERE user_id = $1`, [userId]);
    if (!v) throw notFound();
    return v;
  };

  // ------------------------------------------------------------ health

  app.get("/v1/health", async () => ({ ok: true }));

  // ------------------------------------------------------------ auth

  app.post("/v1/auth/register/options", async (req) => {
    const regLimit = config.limits.registerPerHour;
    if (!(await consume(ipBucket("register", req.ipPrefix), regLimit, regLimit / 3600))) {
      throw Object.assign(new Error("too many attempts"), { statusCode: 429 });
    }
    const { userId, challengeId, options } = await beginRegistration(null);
    return { userId, challengeId, options };
  });

  app.post("/v1/auth/register/verify", async (req, reply) => {
    const body = z.object({ challengeId: uuid, response: z.object({}).passthrough() }).parse(req.body);
    const { userId } = await finishRegistration(body);
    const { token } = await createSession(userId);
    setSessionCookie(reply, token);
    return { userId };
  });

  app.post("/v1/auth/login/options", async (req) => {
    const loginLimit = config.limits.loginOptionsPerFiveMin;
    if (!(await consume(ipBucket("login", req.ipPrefix), loginLimit, loginLimit / 300))) {
      throw Object.assign(new Error("too many attempts"), { statusCode: 429 });
    }
    return beginLogin();
  });

  app.post("/v1/auth/login/verify", async (req, reply) => {
    const body = z.object({ challengeId: uuid, response: z.object({}).passthrough() }).parse(req.body);
    const { userId } = await finishLogin({
      ...body,
      ipPrefix: req.ipPrefix,
      userAgentClass: req.uaClass,
    });
    if (!(await consume(accountBucket("assert", userId), config.limits.assertionPerFiveMin, 10 / 300))) {
      await audit(userId, null, "rate_limit.tripped", req.ipPrefix, req.uaClass);
      throw Object.assign(new Error("too many attempts"), { statusCode: 429 });
    }
    // A fresh session on every authentication: no fixation, no reuse.
    const { token } = await createSession(userId);
    setSessionCookie(reply, token);
    await audit(userId, null, "session.rotated", req.ipPrefix, req.uaClass);
    return { userId };
  });

  // -------------------------------------------- account identity keys (§1b)
  //
  // The passkey routes above are the stronger credential and remain the default.
  // These exist because a passkey needs a platform authenticator and a stored
  // credential, and a vault whose only copy lives on the server has to be
  // reachable from a browser that has neither.

  const labelBody = z.object({ label: z.string().max(128) });

  app.post("/v1/auth/key/options", async (req) => {
    const body = labelBody.extend({ purpose: z.enum(["key_register", "key_login"]) }).parse(req.body);
    const label = normalizeLabel(body.label);

    // Both the address and the label are throttled. The address limit stops a
    // sweep across many accounts; the label limit stops a sweep against one.
    const perFive = config.limits.accountKeyAttemptsPerFiveMin;
    const ok =
      (await consume(ipBucket("keyauth", req.ipPrefix), perFive * 3, (perFive * 3) / 300)) &&
      (await consume(`keyauth:label:${label}`, perFive, perFive / 300));
    if (!ok) throw Object.assign(new Error("too many attempts"), { statusCode: 429 });

    if (body.purpose === "key_register") {
      const regLimit = config.limits.registerPerHour;
      if (!(await consume(ipBucket("register", req.ipPrefix), regLimit, regLimit / 3600))) {
        throw Object.assign(new Error("too many attempts"), { statusCode: 429 });
      }
    }
    return beginAccountKey({ label, purpose: body.purpose });
  });

  app.post("/v1/auth/key/register", async (req, reply) => {
    const body = labelBody
      .extend({ challengeId: uuid, publicKey: b64, signature: b64 })
      .parse(req.body);
    const { userId } = await finishAccountKeyRegister({
      challengeId: body.challengeId,
      label: normalizeLabel(body.label),
      publicKey: toBuf(body.publicKey),
      signature: toBuf(body.signature),
      ipPrefix: req.ipPrefix,
      userAgentClass: req.uaClass,
    });
    const { token } = await createSession(userId);
    setSessionCookie(reply, token);
    return { userId };
  });

  app.post("/v1/auth/key/verify", async (req, reply) => {
    const body = labelBody.extend({ challengeId: uuid, signature: b64 }).parse(req.body);
    const { userId } = await finishAccountKeyLogin({
      challengeId: body.challengeId,
      label: normalizeLabel(body.label),
      signature: toBuf(body.signature),
      ipPrefix: req.ipPrefix,
      userAgentClass: req.uaClass,
    });
    // With two-step sign-in on, the passphrase proof earns a short-lived
    // ticket, not a session. Only a code from the authenticator app (or a
    // recovery code) turns the ticket into a session.
    if (await twoFactor.isEnabled(userId)) {
      const ticket = await twoFactor.issueTicket(userId);
      await audit(userId, null, "2fa.challenged", req.ipPrefix, req.uaClass);
      return { twoFactorRequired: true, ticket };
    }
    // A fresh session on every authentication: no fixation, no reuse.
    const { token } = await createSession(userId);
    setSessionCookie(reply, token);
    await audit(userId, null, "session.rotated", req.ipPrefix, req.uaClass);
    return { userId };
  });

  // ------------------------------------------------- two-step sign-in (2FA)

  app.post("/v1/auth/2fa/verify", async (req, reply) => {
    const body = z.object({ ticket: z.string().min(20).max(100), code: z.string().min(6).max(20) }).parse(req.body);
    if (!(await consume(ipBucket("2fa", req.ipPrefix), 30, 30 / 300))) {
      throw Object.assign(new Error("too many attempts"), { statusCode: 429 });
    }
    const r = await twoFactor.redeemTicket(body.ticket, body.code);
    if (!r.ok) {
      if (r.userId) await audit(r.userId, null, "2fa.failed", req.ipPrefix, req.uaClass);
      // "expired" covers spent, timed-out and out-of-attempts tickets alike.
      throw Object.assign(
        new Error(r.reason === "expired" ? "sign-in expired — start again" : "that code doesn't match"),
        { statusCode: r.reason === "expired" ? 410 : 401 },
      );
    }
    const { token } = await createSession(r.userId);
    setSessionCookie(reply, token);
    await audit(r.userId, null, r.kind === "recovery" ? "2fa.recovery_code_used" : "2fa.passed", req.ipPrefix, req.uaClass);
    await audit(r.userId, null, "session.rotated", req.ipPrefix, req.uaClass);
    return { userId: r.userId, usedRecoveryCode: r.kind === "recovery" };
  });

  app.get("/v1/auth/2fa", async (req) => {
    const { userId } = await requireAuth(req);
    return twoFactor.status(userId);
  });

  app.post("/v1/auth/2fa/setup", async (req) => {
    const { userId } = await requireAuth(req);
    return twoFactor.beginSetup(userId);
  });

  app.post("/v1/auth/2fa/enable", async (req) => {
    const { userId } = await requireAuth(req);
    const { code } = z.object({ code: z.string().min(6).max(8) }).parse(req.body);
    const recoveryCodes = await twoFactor.confirmSetup(userId, code);
    await audit(userId, null, "2fa.enabled", req.ipPrefix, req.uaClass);
    return { recoveryCodes };
  });

  app.post("/v1/auth/2fa/disable", async (req) => {
    const { userId } = await requireAuth(req);
    const { code } = z.object({ code: z.string().min(6).max(20) }).parse(req.body);
    if (!(await consume(accountBucket("2fa-off", userId), 10, 10 / 300))) {
      throw Object.assign(new Error("too many attempts"), { statusCode: 429 });
    }
    // Turning it off needs a current code: a stolen session alone cannot remove it.
    if (!(await twoFactor.checkSecondFactor(userId, code))) {
      throw Object.assign(new Error("that code doesn't match"), { statusCode: 401 });
    }
    await twoFactor.disable(userId);
    await audit(userId, null, "2fa.disabled", req.ipPrefix, req.uaClass);
    return { ok: true };
  });

  app.get("/v1/auth/session", async (req) => ({
    authenticated: req.auth !== null && req.auth.scope === "vault",
    guardian: req.auth !== null && req.auth.scope === "guardian",
  }));

  app.post("/v1/auth/logout", async (req, reply) => {
    if (req.auth) await revokeSession(req.auth.sessionId);
    reply.clearCookie(cookieNameFor(req), { path: "/", httpOnly: true, ...cookieAttrsFor(req) });
    return { ok: true };
  });

  app.post("/v1/auth/logout-all", async (req, reply) => {
    const { userId } = await requireAuth(req);
    await revokeAllSessions(userId);
    await audit(userId, null, "session.revoked_all", req.ipPrefix, req.uaClass);
    reply.clearCookie(cookieNameFor(req), { path: "/", httpOnly: true, ...cookieAttrsFor(req) });
    return { ok: true };
  });

  // ------------------------------------------------------------ vault header

  app.post("/v1/vault", async (req) => {
    const { userId } = await requireAuth(req);
    const body = z
      .object({ formatVersion: z.number().int(), keyGeneration: z.number().int(), header: b64 })
      .parse(req.body);

    const existing = await one(`SELECT id FROM vaults WHERE user_id = $1`, [userId]);
    if (existing) throw badRequest("vault already exists");

    const id = randomUUID();
    await tx(async (client) => {
      await client.query(
        `INSERT INTO vaults (id, user_id, format_version, key_generation, header)
         VALUES ($1, $2, $3, $4, $5)`,
        [id, userId, body.formatVersion, body.keyGeneration, toBuf(body.header)],
      );
      await client.query(`INSERT INTO vault_cursor (vault_id, counter) VALUES ($1, 0)`, [id]);
    });
    await audit(userId, null, "vault.created", req.ipPrefix, req.uaClass);
    return { vaultId: id };
  });

  app.get("/v1/vault", async (req) => {
    const { userId } = await requireAuth(req);
    if (!(await consume(accountBucket("vaultget", userId), config.limits.vaultHeaderFetchPerHour, 20 / 3600))) {
      throw Object.assign(new Error("too many requests"), { statusCode: 429 });
    }
    const v = await ownVault(userId);
    await audit(userId, null, "vault.header_fetched", req.ipPrefix, req.uaClass);
    // The header carries the wrapped vault key. The server cannot open it.
    return {
      vaultId: v.id,
      formatVersion: v.format_version,
      keyGeneration: v.key_generation,
      header: toB64(v.header),
      storageBytesUsed: Number(v.storage_bytes_used),
      storageQuotaBytes: Number(v.storage_quota_bytes),
    };
  });

  /**
   * Which key generation the vault is on — no header. Devices ask this on every
   * sync and at unlock, to notice a rotation made elsewhere. It carries nothing
   * an offline guesser could use (the header, with its wrapped key, stays behind
   * GET /v1/vault and its tight per-account limit), so routine checks no longer
   * use up that limit and lock a new device out (found 2026-10-13).
   */
  app.get("/v1/vault/generation", async (req) => {
    const { userId } = await requireAuth(req);
    const v = await ownVault(userId);
    return { vaultId: v.id, keyGeneration: v.key_generation };
  });

  app.put("/v1/vault/header", async (req) => {
    const { userId } = await requireAuth(req);
    const body = z.object({ header: b64, keyGeneration: z.number().int() }).parse(req.body);
    const v = await ownVault(userId);
    await query(`UPDATE vaults SET header = $1, key_generation = $2, updated_at = now() WHERE id = $3`, [
      toBuf(body.header),
      body.keyGeneration,
      v.id,
    ]);
    await audit(userId, null, "vault.header_replaced", req.ipPrefix, req.uaClass);
    return { ok: true };
  });

  // ------------------------------------------------------- manifest (Part IV)
  //
  // The server stores signed bytes it cannot produce, cannot alter undetectably
  // and — thanks to the head trigger — cannot wind backwards. Nothing here
  // verifies a signature: the server is not trusted to, and a check it performed
  // would mean nothing to a client that must do it anyway.

  app.put("/v1/manifest", async (req) => {
    const { userId } = await requireAuth(req);
    const body = z
      .object({ counter: z.number().int().min(1), envelope: b64, envelopeHash: b64 })
      .parse(req.body);
    const v = await ownVault(userId);

    const hash = toBuf(body.envelopeHash);
    if (hash.length !== 32) throw badRequest("envelope hash");

    try {
      return await tx(async (client) => {
        await client.query(
          `INSERT INTO vault_manifests (vault_id, counter, envelope, envelope_hash)
           VALUES ($1, $2, $3, $4)
           ON CONFLICT (vault_id, counter) DO NOTHING`,
          [v.id, body.counter, toBuf(body.envelope), hash],
        );
        const head = await client.query(
          `INSERT INTO vault_manifest_head (vault_id, counter) VALUES ($1, $2)
           ON CONFLICT (vault_id) DO UPDATE SET counter = EXCLUDED.counter, updated_at = now()
           RETURNING counter`,
          [v.id, body.counter],
        );
        return { counter: Number(head.rows[0].counter) };
      });
    } catch (e) {
      // The trigger refuses a counter that does not advance. That is a client
      // racing another client, not a server fault.
      if (/must increase/.test(e.message)) {
        throw Object.assign(new Error("a newer manifest already exists"), { statusCode: 409 });
      }
      throw e;
    }
  });

  // Readable by guardians too: it is signed, it holds no secret, and it is the
  // roster a guardian must check a requester against.
  app.get("/v1/manifest", async (req) => {
    const { userId } = await requireAny(req);
    const v = await ownVault(userId);
    const row = await one(
      `SELECT m.counter, m.envelope FROM vault_manifest_head h
         JOIN vault_manifests m ON m.vault_id = h.vault_id AND m.counter = h.counter
        WHERE h.vault_id = $1`,
      [v.id],
    );
    if (!row) return { counter: 0, envelope: null };
    return { counter: Number(row.counter), envelope: toB64(row.envelope) };
  });

  // One older manifest, for walking the chain after a gap (Part IV §4, F2).
  app.get("/v1/manifest/:counter", async (req) => {
    const { userId } = await requireAuth(req);
    const counter = z.coerce.number().int().min(1).parse(req.params.counter);
    const v = await ownVault(userId);
    const row = await one(`SELECT envelope FROM vault_manifests WHERE vault_id = $1 AND counter = $2`, [
      v.id,
      counter,
    ]);
    if (!row) throw notFound();
    return { counter, envelope: toB64(row.envelope) };
  });

  app.put("/v1/attestation", async (req) => {
    const { userId } = await requireAuth(req);
    const body = z
      .object({
        pubkey: b64,
        counter: z.number().int().min(1),
        envelopeHash: b64,
        attestedAt: z.number().int().min(0),
        signature: b64,
      })
      .parse(req.body);
    const v = await ownVault(userId);

    const pubkey = toBuf(body.pubkey);
    const hash = toBuf(body.envelopeHash);
    const sig = toBuf(body.signature);
    if (pubkey.length !== 32 || hash.length !== 32 || sig.length !== 64) throw badRequest("attestation");

    try {
      await query(
        `INSERT INTO device_attestations (vault_id, device_pubkey, counter, envelope_hash, attested_at, signature)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (vault_id, device_pubkey) DO UPDATE
           SET counter = EXCLUDED.counter, envelope_hash = EXCLUDED.envelope_hash,
               attested_at = EXCLUDED.attested_at, signature = EXCLUDED.signature, updated_at = now()`,
        [v.id, pubkey, body.counter, hash, body.attestedAt, sig],
      );
    } catch (e) {
      if (/must increase/.test(e.message)) {
        throw Object.assign(new Error("a newer attestation already exists"), { statusCode: 409 });
      }
      throw e;
    }
    return { ok: true };
  });

  app.get("/v1/attestations", async (req) => {
    const { userId } = await requireAuth(req);
    const v = await ownVault(userId);
    const rows = await many(
      `SELECT device_pubkey, counter, envelope_hash, attested_at, signature
         FROM device_attestations WHERE vault_id = $1 ORDER BY device_pubkey LIMIT 128`,
      [v.id],
    );
    return {
      attestations: rows.map((r) => ({
        pubkey: toB64(r.device_pubkey),
        counter: Number(r.counter),
        envelopeHash: toB64(r.envelope_hash),
        attestedAt: Number(r.attested_at),
        signature: toB64(r.signature),
      })),
    };
  });

  // ------------------------------------------ device approval (Part III §4)
  //
  // The server relays public keys and a nonce between two of the user's devices
  // and records where the ceremony has got to. It does not decide anything: the
  // approval that counts is a device signature inside the signed manifest.

  const hex = (b) => Buffer.from(b).toString("hex");
  const key32 = z.string().regex(/^[0-9a-f]{64}$/, "expected a 32-byte hex key");
  const nonce16 = z.string().regex(/^[0-9a-f]{32}$/, "expected a 16-byte hex nonce");

  const enrolmentOut = (r) => ({
    id: r.id,
    signPub: hex(r.sign_pub),
    dhPub: hex(r.dh_pub),
    platform: r.platform,
    nonce: hex(r.nonce),
    approverSignPub: r.approver_sign_pub ? hex(r.approver_sign_pub) : null,
    approverDhPub: r.approver_dh_pub ? hex(r.approver_dh_pub) : null,
    status: r.status,
    createdAt: r.created_at,
  });

  app.post("/v1/enrolments", async (req) => {
    const { userId } = await requireAuth(req);
    const body = z
      .object({ signPub: key32, dhPub: key32, platform: z.string().max(64), nonce: nonce16 })
      .parse(req.body);
    if (!(await consume(accountBucket("enrol", userId), config.limits.deviceRegisterPerHour, 5 / 3600))) {
      throw Object.assign(new Error("too many attempts"), { statusCode: 429 });
    }
    const id = randomUUID();
    await query(
      `INSERT INTO device_enrolments (id, user_id, sign_pub, dh_pub, platform, nonce, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6, now() + interval '15 minutes')`,
      [id, userId, Buffer.from(body.signPub, "hex"), Buffer.from(body.dhPub, "hex"), body.platform, Buffer.from(body.nonce, "hex")],
    );
    await audit(userId, null, "device.enrolment_requested", req.ipPrefix, req.uaClass);
    return { id };
  });

  app.get("/v1/enrolments", async (req) => {
    const { userId } = await requireAuth(req);
    const rows = await many(
      `SELECT * FROM device_enrolments
        WHERE user_id = $1 AND expires_at > now() AND status IN ('pending', 'claimed')
        ORDER BY created_at DESC LIMIT 20`,
      [userId],
    );
    return { enrolments: rows.map(enrolmentOut) };
  });

  app.get("/v1/enrolments/:id", async (req) => {
    const { userId } = await requireAuth(req);
    const id = uuid.parse(req.params.id);
    const r = await one(`SELECT * FROM device_enrolments WHERE id = $1 AND user_id = $2`, [id, userId]);
    if (!r) throw notFound();
    return enrolmentOut(r);
  });

  // An existing device takes on the approval. Its keys go to the joining device,
  // which needs them to compute the same six digits.
  app.post("/v1/enrolments/:id/claim", async (req) => {
    const { userId } = await requireAuth(req);
    const id = uuid.parse(req.params.id);
    const body = z.object({ approverSignPub: key32, approverDhPub: key32 }).parse(req.body);
    const r = await query(
      `UPDATE device_enrolments SET approver_sign_pub = $3, approver_dh_pub = $4, status = 'claimed'
        WHERE id = $1 AND user_id = $2 AND status IN ('pending', 'claimed') AND expires_at > now()`,
      [id, userId, Buffer.from(body.approverSignPub, "hex"), Buffer.from(body.approverDhPub, "hex")],
    );
    if (r.rowCount === 0) throw notFound();
    return { ok: true };
  });

  app.post("/v1/enrolments/:id/complete", async (req) => {
    const { userId } = await requireAuth(req);
    const id = uuid.parse(req.params.id);
    const body = z.object({ status: z.enum(["approved", "rejected"]) }).parse(req.body);
    const r = await query(
      `UPDATE device_enrolments SET status = $3
        WHERE id = $1 AND user_id = $2 AND status = 'claimed'`,
      [id, userId, body.status],
    );
    if (r.rowCount === 0) throw notFound();
    await audit(
      userId,
      null,
      body.status === "approved" ? "device.enrolment_approved" : "device.enrolment_rejected",
      req.ipPrefix,
      req.uaClass,
    );
    return { ok: true };
  });

  // --------------------------------------------- guardian pairing (Part IX)

  // Unambiguous characters only: no 0/O, 1/I/L. Eight of them is 40 bits, and
  // redemption is rate-limited, so guessing a live code inside its ten minutes is
  // not a realistic attack.
  const CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
  const newCode = () => {
    const bytes = randomBytes(8);
    let out = "";
    for (const b of bytes) out += CODE_ALPHABET[b % CODE_ALPHABET.length];
    return `${out.slice(0, 4)}-${out.slice(4)}`;
  };
  const codeHash = (code) =>
    createHash("sha256").update(code.replace(/[^A-Z0-9]/gi, "").toUpperCase()).digest();

  const pairingOut = (r) => ({
    id: r.id,
    deviceSignPub: hex(r.device_sign_pub),
    deviceDhPub: hex(r.device_dh_pub),
    vaultId: r.vault_id,
    identityPub: hex(r.identity_pub),
    nonce: hex(r.nonce),
    guardianSignPub: r.guardian_sign_pub ? hex(r.guardian_sign_pub) : null,
    guardianDhPub: r.guardian_dh_pub ? hex(r.guardian_dh_pub) : null,
    status: r.status,
  });

  app.post("/v1/guardian-pairings", async (req) => {
    const { userId } = await requireAuth(req);
    const body = z
      .object({ deviceSignPub: key32, deviceDhPub: key32, vaultId: uuid, identityPub: key32 })
      .parse(req.body);
    // The vault id here is the vault's *cryptographic* id, from inside its
    // header — not this server's row id for it, which is a different value the
    // server made up. The server cannot check it and does not try: it is covered
    // by the six digits both screens compare, so a server that changed it would
    // change the digits on one screen and not the other.
    await ownVault(userId); // an account with no vault has nothing to guard
    const id = randomUUID();
    const code = newCode();
    const nonce = randomBytes(16);
    await query(
      `INSERT INTO guardian_pairings
         (id, user_id, code_hash, device_sign_pub, device_dh_pub, vault_id, identity_pub, nonce, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now() + interval '10 minutes')`,
      [
        id,
        userId,
        codeHash(code),
        Buffer.from(body.deviceSignPub, "hex"),
        Buffer.from(body.deviceDhPub, "hex"),
        body.vaultId,
        Buffer.from(body.identityPub, "hex"),
        nonce,
      ],
    );
    await audit(userId, null, "guardian.pairing_opened", req.ipPrefix, req.uaClass);
    return { id, code, nonce: hex(nonce) };
  });

  app.get("/v1/guardian-pairings/:id", async (req) => {
    const { userId } = await requireAuth(req);
    const id = uuid.parse(req.params.id);
    const r = await one(`SELECT * FROM guardian_pairings WHERE id = $1 AND user_id = $2`, [id, userId]);
    if (!r) throw notFound();
    return pairingOut(r);
  });

  /**
   * The guardian's side. No session is needed to redeem — the guardian has none
   * yet — so the code is the credential, and redemption is throttled per source.
   * What it earns is a guardian session: the relay and the public manifest.
   * If the person then rejects the six digits, the guardian never enters the
   * signed roster, and no vault device will ever send it a request.
   */
  app.post("/v1/guardian-pairings/redeem", async (req, reply) => {
    const limit = config.limits.pairingRedeemPerHour;
    if (!(await consume(ipBucket("pair-redeem", req.ipPrefix), limit, limit / 3600))) {
      throw Object.assign(new Error("too many attempts"), { statusCode: 429 });
    }
    const body = z
      .object({ code: z.string().min(8).max(12), guardianSignPub: key32, guardianDhPub: key32 })
      .parse(req.body);
    const r = await one(
      `UPDATE guardian_pairings
          SET guardian_sign_pub = $2, guardian_dh_pub = $3, status = 'redeemed'
        WHERE code_hash = $1 AND status = 'open' AND expires_at > now()
        RETURNING *`,
      [codeHash(body.code), Buffer.from(body.guardianSignPub, "hex"), Buffer.from(body.guardianDhPub, "hex")],
    );
    // One answer for "no such code", "expired" and "already used".
    if (!r) throw Object.assign(new Error("that code is not valid"), { statusCode: 400 });

    const { token } = await createGuardianSession(r.user_id, Buffer.from(body.guardianSignPub, "hex"));
    setSessionCookie(reply, token);
    return pairingOut(r);
  });

  app.post("/v1/guardian-pairings/:id/confirm", async (req) => {
    const { userId } = await requireAuth(req);
    const id = uuid.parse(req.params.id);
    const r = await query(
      `UPDATE guardian_pairings SET status = 'confirmed'
        WHERE id = $1 AND user_id = $2 AND status = 'redeemed'`,
      [id, userId],
    );
    if (r.rowCount === 0) throw notFound();
    await audit(userId, null, "guardian.paired", req.ipPrefix, req.uaClass);
    return { ok: true };
  });

  // Removing a guardian from the roster is the vault's decision, in the signed
  // manifest. This makes the server stop serving it at once as well.
  app.post("/v1/guardians/revoke", async (req) => {
    const { userId } = await requireAuth(req);
    const body = z.object({ guardianSignPub: key32 }).parse(req.body);
    await revokeGuardianSessions(userId, Buffer.from(body.guardianSignPub, "hex"));
    await audit(userId, null, "guardian.revoked", req.ipPrefix, req.uaClass);
    return { ok: true };
  });

  // --------------------------------------------------- relay (Part IX §3)
  //
  // Opaque blobs, a 60-second life, collected once. The server cannot read a
  // request or an answer, cannot forge either — both are device-signed inside
  // the seal — and cannot replay one. What it can do is refuse to relay, and
  // the vault device reports that as "guardian unreachable", not as anything
  // more hopeful.

  const RELAY_TTL_SECONDS = 60;

  app.post("/v1/relay/requests", async (req) => {
    const { userId } = await requireAuth(req);
    const body = z
      .object({ requestId: uuid, guardianSignPub: key32, sealed: b64 })
      .parse(req.body);
    if (!(await consume(accountBucket("relay", userId), config.limits.relayRequestsPerMinute, config.limits.relayRequestsPerMinute / 60))) {
      throw Object.assign(new Error("too many requests"), { statusCode: 429 });
    }
    const sealed = toBuf(body.sealed);
    if (sealed.length > 64 * 1024) throw badRequest("request too large");
    try {
      await query(
        `INSERT INTO relay_messages (id, user_id, guardian_key, request, expires_at)
         VALUES ($1, $2, $3, $4, now() + ($5 || ' seconds')::interval)`,
        [body.requestId, userId, Buffer.from(body.guardianSignPub, "hex"), sealed, String(RELAY_TTL_SECONDS)],
      );
    } catch (e) {
      // 23505: the request id has been used. Single use means single use.
      if (e.code === "23505") throw Object.assign(new Error("request id already used"), { statusCode: 409 });
      throw e;
    }
    await audit(userId, null, "relay.request", req.ipPrefix, req.uaClass);
    return { ok: true, expiresInSeconds: RELAY_TTL_SECONDS };
  });

  app.get("/v1/relay/inbox", async (req) => {
    const { userId, guardianKey } = await requireGuardian(req);
    const rows = await many(
      `SELECT id, request, created_at FROM relay_messages
        WHERE user_id = $1 AND guardian_key = $2 AND responded_at IS NULL AND expires_at > now()
        ORDER BY created_at LIMIT 20`,
      [userId, guardianKey],
    );
    // How many requests this guardian has been sent in the last minute and the
    // last day. The guardian enforces its own burst limit from what it has seen;
    // this is the server's count, shown alongside, so a gap between the two is
    // itself visible.
    const counts = await one(
      `SELECT count(*) FILTER (WHERE created_at > now() - interval '60 seconds')::int AS minute,
              count(*) FILTER (WHERE created_at > now() - interval '1 day')::int AS day
         FROM relay_messages WHERE user_id = $1 AND guardian_key = $2`,
      [userId, guardianKey],
    );
    return {
      requests: rows.map((r) => ({ requestId: r.id, sealed: toB64(r.request), createdAt: r.created_at })),
      recent: { minute: counts.minute, day: counts.day },
    };
  });

  app.post("/v1/relay/requests/:id/response", async (req) => {
    const { userId, guardianKey } = await requireGuardian(req);
    const id = uuid.parse(req.params.id);
    const body = z.object({ sealed: b64 }).parse(req.body);
    const sealed = toBuf(body.sealed);
    if (sealed.length > 64 * 1024) throw badRequest("response too large");
    const r = await query(
      `UPDATE relay_messages SET response = $4, responded_at = now()
        WHERE id = $1 AND user_id = $2 AND guardian_key = $3
          AND responded_at IS NULL AND expires_at > now()`,
      [id, userId, guardianKey, sealed],
    );
    // Expired, already answered, or addressed to another guardian: one answer.
    if (r.rowCount === 0) throw notFound();
    await audit(userId, null, "relay.response", req.ipPrefix, req.uaClass);
    return { ok: true };
  });

  app.get("/v1/relay/requests/:id/response", async (req) => {
    const { userId } = await requireAuth(req);
    const id = uuid.parse(req.params.id);
    const r = await one(
      `UPDATE relay_messages SET response_collected_at = now()
        WHERE id = $1 AND user_id = $2 AND response IS NOT NULL AND response_collected_at IS NULL
        RETURNING response`,
      [id, userId],
    );
    if (!r) {
      // "Waiting" only while it is genuinely unanswered and alive. An answer
      // already collected is gone — reporting it as still pending would leave a
      // client polling for something that will never come.
      const pending = await one(
        `SELECT expires_at > now() AND response IS NULL AS waiting
           FROM relay_messages WHERE id = $1 AND user_id = $2`,
        [id, userId],
      );
      if (pending?.waiting) return { status: "waiting" };
      throw notFound();
    }
    return { status: "answered", sealed: toB64(r.response) };
  });

  // A plaintext export happened (Part V §6). The server cannot see what was
  // exported and does not need to; the event exists so it shows up in the
  // account's security log, where an export nobody remembers doing is noticed.
  app.post("/v1/audit/plaintext-export", async (req) => {
    const { userId } = await requireAuth(req);
    await audit(userId, null, "vault.plaintext_export", req.ipPrefix, req.uaClass);
    return { ok: true };
  });

  // What needs this device's attention: devices waiting to be approved.
  app.get("/v1/attention", async (req) => {
    const { userId } = await requireAuth(req);
    const r = await one(
      `SELECT count(*)::int AS n FROM device_enrolments
        WHERE user_id = $1 AND expires_at > now() AND status IN ('pending', 'claimed')`,
      [userId],
    );
    return { deviceEnrolments: r.n };
  });

  // ------------------------------------------------------------ devices

  app.get("/v1/devices", async (req) => {
    const { userId } = await requireAuth(req);
    const rows = await many(
      `SELECT id, platform, created_at, last_seen_at, revoked_at, encode(public_key, 'base64') AS public_key
         FROM devices WHERE user_id = $1 ORDER BY created_at`,
      [userId],
    );
    // No device names here: names are user data and live encrypted in the signed
    // manifest from L6 (master spec, Part XII §2).
    return { devices: rows };
  });

  app.post("/v1/devices", async (req) => {
    const { userId } = await requireAuth(req);
    if (!(await consume(accountBucket("devreg", userId), config.limits.deviceRegisterPerHour, 5 / 3600))) {
      throw Object.assign(new Error("too many requests"), { statusCode: 429 });
    }
    const body = z.object({ publicKey: b64, platform: z.string().max(32) }).parse(req.body);
    const id = randomUUID();
    await query(`INSERT INTO devices (id, user_id, public_key, platform) VALUES ($1, $2, $3, $4)`, [
      id,
      userId,
      toBuf(body.publicKey),
      body.platform,
    ]);
    await audit(userId, id, "device.registered", req.ipPrefix, req.uaClass);
    return { deviceId: id };
  });

  app.delete("/v1/devices/:id", async (req) => {
    const { userId } = await requireAuth(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    // Scoped by user_id: another account's device id simply does not exist here.
    const r = await query(
      `UPDATE devices SET revoked_at = now() WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL`,
      [id, userId],
    );
    if (r.rowCount === 0) throw notFound();
    await audit(userId, id, "device.revoked", req.ipPrefix, req.uaClass);
    return { ok: true };
  });

  // ------------------------------------------------------------ sync

  app.get("/v1/sync", async (req) => {
    const { userId } = await requireAuth(req);
    const { since } = z.object({ since: z.coerce.number().int().min(0).default(0) }).parse(req.query);
    const v = await ownVault(userId);

    const records = await many(
      `SELECT id, revision, key_generation, is_tombstone, cursor,
              encode(envelope, 'base64') AS envelope,
              encode(content_hash, 'base64') AS content_hash
         FROM vault_records WHERE vault_id = $1 AND cursor > $2 ORDER BY cursor LIMIT 500`,
      [v.id, since],
    );
    const files = await many(
      `SELECT id, revision, key_generation, chunk_count, ciphertext_bytes, is_tombstone, cursor,
              encode(header, 'base64') AS header,
              encode(content_hash, 'base64') AS content_hash
         FROM vault_files WHERE vault_id = $1 AND cursor > $2 ORDER BY cursor LIMIT 200`,
      [v.id, since],
    );
    const cur = await one(`SELECT counter FROM vault_cursor WHERE vault_id = $1`, [v.id]);

    // `bigint` comes out of node-postgres as a STRING, because a 64-bit integer
    // does not fit a JavaScript number in general. Ours always do — revisions and
    // chunk counts are small — so they are converted here rather than leaving
    // every consumer to remember. They did not remember: a revision arriving as
    // "1" instead of 1 is what broke the first manifest the client tried to
    // publish over a pulled object.
    return {
      cursor: Number(cur.counter),
      records: records.map((r) => ({ ...r, revision: Number(r.revision), cursor: Number(r.cursor) })),
      files: files.map((f) => ({
        ...f,
        revision: Number(f.revision),
        cursor: Number(f.cursor),
        chunk_count: Number(f.chunk_count),
        ciphertext_bytes: Number(f.ciphertext_bytes),
      })),
    };
  });

  app.post("/v1/sync", async (req) => {
    const { userId } = await requireAuth(req);
    if (!(await consume(accountBucket("push", userId), config.limits.syncPushPerMinute, 2))) {
      throw Object.assign(new Error("too many requests"), { statusCode: 429 });
    }
    const body = z
      .object({
        operationId: uuid,
        records: z
          .array(
            z.object({
              id: uuid,
              revision: z.number().int().min(1),
              keyGeneration: z.number().int().min(1).max(65535).default(1),
              envelope: b64,
              contentHash: b64,
              isTombstone: z.boolean().default(false),
            }),
          )
          .max(200)
          .default([]),
        files: z
          .array(
            z.object({
              id: uuid,
              revision: z.number().int().min(1),
              keyGeneration: z.number().int().min(1).max(65535).default(1),
              header: b64,
              contentHash: b64,
              chunkCount: z.number().int().min(0).max(4096),
              ciphertextBytes: z.number().int().min(0),
              isTombstone: z.boolean().default(false),
            }),
          )
          .max(50)
          .default([]),
        // The signed manifest naming these objects, stored in the same
        // transaction: objects and the manifest that lists them land together
        // or not at all. Pushed separately, a device that stopped between the
        // two left objects no manifest named, and every other device then
        // (rightly) raised V9 — for good (found 2026-10-15).
        manifest: z.object({ counter: z.number().int().min(1), envelope: b64, envelopeHash: b64 }).optional(),
      })
      .parse(req.body);

    const v = await ownVault(userId);
    if (body.manifest && toBuf(body.manifest.envelopeHash).length !== 32) throw badRequest("envelope hash");

    try {
      const cursor = await tx(async (client) => {
        // Replay protection: an operation id may be accepted exactly once.
        const dup = await client.query(
          `INSERT INTO sync_operations (id, vault_id, device_id) VALUES ($1, $2, $3)
           ON CONFLICT (id) DO NOTHING`,
          [body.operationId, v.id, req.auth.deviceId],
        );
        if (dup.rowCount === 0) {
          throw Object.assign(new Error("operation already applied"), { statusCode: 409 });
        }

        const next = await bumpCursor(client, v.id);

        for (const r of body.records) {
          // (revision, key generation) may only move forward: a new revision, or
          // the same revision re-encrypted by a vault-key rotation. A convenience
          // check — the client's own AAD binding is what prevents a rollback.
          const res = await client.query(
            `INSERT INTO vault_records (id, vault_id, revision, envelope, content_hash, is_tombstone, author_device, cursor, key_generation)
                  VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             ON CONFLICT (vault_id, id) DO UPDATE
                    SET revision = EXCLUDED.revision,
                        key_generation = EXCLUDED.key_generation,
                        envelope = EXCLUDED.envelope,
                        content_hash = EXCLUDED.content_hash,
                        is_tombstone = EXCLUDED.is_tombstone,
                        updated_at = now(),
                        cursor = EXCLUDED.cursor
                  WHERE (vault_records.revision, vault_records.key_generation) < (EXCLUDED.revision, EXCLUDED.key_generation)`,
            [r.id, v.id, r.revision, toBuf(r.envelope), toBuf(r.contentHash), r.isTombstone, req.auth.deviceId, next, r.keyGeneration],
          );
          if (res.rowCount === 0) {
            throw Object.assign(new Error(`stale revision for record ${r.id}`), { statusCode: 409 });
          }
        }

        for (const f of body.files) {
          const res = await client.query(
            `INSERT INTO vault_files (id, vault_id, revision, header, content_hash, chunk_count, ciphertext_bytes, is_tombstone, author_device, cursor, key_generation)
                  VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
             ON CONFLICT (vault_id, id) DO UPDATE
                    SET revision = EXCLUDED.revision,
                        key_generation = EXCLUDED.key_generation,
                        header = EXCLUDED.header,
                        content_hash = EXCLUDED.content_hash,
                        chunk_count = EXCLUDED.chunk_count,
                        ciphertext_bytes = EXCLUDED.ciphertext_bytes,
                        is_tombstone = EXCLUDED.is_tombstone,
                        updated_at = now(),
                        cursor = EXCLUDED.cursor
                  WHERE (vault_files.revision, vault_files.key_generation) < (EXCLUDED.revision, EXCLUDED.key_generation)`,
            [
              f.id, v.id, f.revision, toBuf(f.header), toBuf(f.contentHash),
              f.chunkCount, f.ciphertextBytes, f.isTombstone, req.auth.deviceId, next, f.keyGeneration,
            ],
          );
          if (res.rowCount === 0) {
            throw Object.assign(new Error(`stale revision for file ${f.id}`), { statusCode: 409 });
          }
        }

        if (body.manifest) {
          await client.query(
            `INSERT INTO vault_manifests (vault_id, counter, envelope, envelope_hash)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (vault_id, counter) DO NOTHING`,
            [v.id, body.manifest.counter, toBuf(body.manifest.envelope), toBuf(body.manifest.envelopeHash)],
          );
          // The head trigger refuses a counter that does not advance: another
          // device published first. The whole push is then rolled back.
          await client.query(
            `INSERT INTO vault_manifest_head (vault_id, counter) VALUES ($1, $2)
             ON CONFLICT (vault_id) DO UPDATE SET counter = EXCLUDED.counter, updated_at = now()`,
            [v.id, body.manifest.counter],
          );
        }

        return next;
      });

      await audit(userId, req.auth.deviceId, "sync.pushed", req.ipPrefix, req.uaClass);
      return { cursor };
    } catch (e) {
      if (/must increase/.test(e.message ?? "")) e = Object.assign(new Error("a newer manifest already exists"), { statusCode: 409 });
      if (e.statusCode === 409) await audit(userId, req.auth.deviceId, "sync.rejected", req.ipPrefix, req.uaClass);
      throw e;
    }
  });

  // ------------------------------------------------------------ file chunks

  app.put("/v1/files/:id/chunks/:index", async (req) => {
    const { userId } = await requireAuth(req);
    const params = z.object({ id: uuid, index: z.coerce.number().int().min(0).max(4095) }).parse(req.params);
    const body = z.object({ ciphertext: b64, chunkHash: b64 }).parse(req.body);
    const v = await ownVault(userId);

    const file = await one(`SELECT id FROM vault_files WHERE vault_id = $1 AND id = $2`, [v.id, params.id]);
    if (!file) throw notFound();

    // Idempotent on (file, index, hash): re-uploading an identical chunk is a
    // no-op, a different chunk at the same coordinates is a hard error.
    const existing = await one(
      `SELECT chunk_hash FROM vault_file_chunks WHERE vault_id = $1 AND file_id = $2 AND chunk_index = $3`,
      [v.id, params.id, params.index],
    );
    const hash = toBuf(body.chunkHash);
    if (existing) {
      if (!Buffer.from(existing.chunk_hash).equals(hash)) {
        throw Object.assign(new Error("chunk already stored with different contents"), { statusCode: 409 });
      }
      return { ok: true, deduplicated: true };
    }

    await query(
      `INSERT INTO vault_file_chunks (vault_id, file_id, chunk_index, ciphertext, chunk_hash)
       VALUES ($1, $2, $3, $4, $5)`,
      [v.id, params.id, params.index, toBuf(body.ciphertext), hash],
    );
    return { ok: true };
  });

  app.get("/v1/files/:id/chunks/:index", async (req) => {
    const { userId } = await requireAuth(req);
    const params = z.object({ id: uuid, index: z.coerce.number().int().min(0).max(4095) }).parse(req.params);
    const v = await ownVault(userId);
    const row = await one(
      `SELECT encode(ciphertext, 'base64') AS ciphertext
         FROM vault_file_chunks WHERE vault_id = $1 AND file_id = $2 AND chunk_index = $3`,
      [v.id, params.id, params.index],
    );
    if (!row) throw notFound();
    return row;
  });

  // ------------------------------------------------------------ audit

  app.get("/v1/audit", async (req) => {
    const { userId } = await requireAuth(req);
    const { limit } = z.object({ limit: z.coerce.number().int().min(1).max(200).default(50) }).parse(req.query);
    const events = await many(
      `SELECT event_type, ip_prefix, user_agent_class, created_at
         FROM audit_events WHERE user_id = $1 ORDER BY created_at DESC LIMIT $2`,
      [userId, limit],
    );
    return { events };
  });

  // ------------------------------------------------------------ organisations
  await registerOrgRoutes(app, { requireAuth });
  await registerSharedRoutes(app, { requireAuth });
}
