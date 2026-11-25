// Two-step sign-in (authenticator codes + recovery codes) for account-name sign-in.

import assert from "node:assert/strict";
import { createHmac, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { after, before, describe, it } from "node:test";
import { buildApp } from "../src/app.js";
import { close, query } from "../src/db.js";
import { asOwner } from "./owner.js";

let app;
const created = [];

before(async () => {
  await query(`DELETE FROM rate_limits`);
  app = await buildApp();
  await app.ready();
});

after(async () => {
  for (const id of created) await query(`DELETE FROM users WHERE id = $1`, [id]);
  await app.close();
  await close();
});

const json = (r) => JSON.parse(r.body);
const cookieOf = (r) => {
  const raw = r.headers["set-cookie"];
  return (Array.isArray(raw) ? raw[0] : raw)?.split(";")[0] ?? null;
};

// Same message shape as accountkey.test.js (and core/src/identity.rs).
const SIGN_DOMAIN = Buffer.from("sns_vault/v1/account-auth\0", "latin1");
const PURPOSE = { key_register: 1, key_login: 2 };
function message(purpose, label, challengeB64) {
  const name = Buffer.from(label, "utf8");
  return Buffer.concat([SIGN_DOMAIN, Buffer.from([PURPOSE[purpose], name.length]), name, Buffer.from(challengeB64, "base64")]);
}

function newKey() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return { pub: publicKey.export({ type: "spki", format: "der" }).subarray(-32), priv: privateKey };
}

async function ceremony(purpose, label, key) {
  const o = json(await app.inject({ method: "POST", url: "/v1/auth/key/options", payload: { label, purpose } }));
  const payload = { challengeId: o.challengeId, label, signature: sign(null, message(purpose, label, o.challenge), key.priv).toString("base64") };
  if (purpose === "key_register") payload.publicKey = key.pub.toString("base64");
  return app.inject({ method: "POST", url: purpose === "key_register" ? "/v1/auth/key/register" : "/v1/auth/key/verify", payload });
}

async function registered() {
  const label = `t2fa${randomBytes(5).toString("hex")}`;
  const key = newKey();
  const r = await ceremony("key_register", label, key);
  assert.equal(r.statusCode, 200, r.body);
  created.push(json(r).userId);
  return { label, key, cookie: cookieOf(r), userId: json(r).userId };
}

/** What a phone authenticator app shows. */
function totp(base32, offsetSteps = 0) {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0;
  let v = 0;
  const out = [];
  for (const c of base32) {
    v = (v << 5) | A.indexOf(c);
    bits += 5;
    if (bits >= 8) {
      out.push((v >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000) + offsetSteps));
  const mac = createHmac("sha1", Buffer.from(out)).update(msg).digest();
  const o = mac[19] & 15;
  const n = ((mac[o] & 127) << 24) | (mac[o + 1] << 16) | (mac[o + 2] << 8) | mac[o + 3];
  return String(n % 1e6).padStart(6, "0");
}

async function enableTwoFactor(cookie) {
  const setup = await app.inject({ method: "POST", url: "/v1/auth/2fa/setup", headers: { cookie } });
  assert.equal(setup.statusCode, 200, setup.body);
  const { secret, uri } = json(setup);
  assert.match(uri, /^otpauth:\/\/totp\//);
  const bad = await app.inject({ method: "POST", url: "/v1/auth/2fa/enable", headers: { cookie }, payload: { code: "000000" } });
  assert.equal(bad.statusCode, 400, "setup was confirmed with a wrong code");
  const ok = await app.inject({ method: "POST", url: "/v1/auth/2fa/enable", headers: { cookie }, payload: { code: totp(secret) } });
  assert.equal(ok.statusCode, 200, ok.body);
  return { secret, recoveryCodes: json(ok).recoveryCodes };
}

describe("two-step sign-in", () => {
  it("gives a ticket, not a session, until the code is right", async () => {
    const acct = await registered();
    const { secret } = await enableTwoFactor(acct.cookie);

    const login = await ceremony("key_login", acct.label, acct.key);
    assert.equal(login.statusCode, 200, login.body);
    assert.equal(json(login).twoFactorRequired, true);
    assert.equal(cookieOf(login), null, "a session was issued before the second step");

    const wrong = await app.inject({ method: "POST", url: "/v1/auth/2fa/verify", payload: { ticket: json(login).ticket, code: "123456" } });
    assert.equal(wrong.statusCode, 401);
    assert.equal(cookieOf(wrong), null);

    // The code from enabling is spent; the next step's code is fresh.
    const right = await app.inject({ method: "POST", url: "/v1/auth/2fa/verify", payload: { ticket: json(login).ticket, code: totp(secret, 1) } });
    assert.equal(right.statusCode, 200, right.body);
    const cookie = cookieOf(right);
    assert.ok(cookie, "no session after a correct code");
    const session = await app.inject({ method: "GET", url: "/v1/auth/session", headers: { cookie } });
    assert.equal(json(session).authenticated, true);

    const again = await app.inject({ method: "POST", url: "/v1/auth/2fa/verify", payload: { ticket: json(login).ticket, code: totp(secret, 1) } });
    assert.equal(again.statusCode, 410, "a spent ticket worked twice");
  });

  it("refuses a code that has already been used", async () => {
    const acct = await registered();
    const { secret } = await enableTwoFactor(acct.cookie);
    // One code, computed once: computing "the next step's code" twice can land
    // in two different 30 s steps on a slow database, and then it is a new code.
    const code = totp(secret, 1);
    const t1 = json(await ceremony("key_login", acct.label, acct.key)).ticket;
    assert.equal((await app.inject({ method: "POST", url: "/v1/auth/2fa/verify", payload: { ticket: t1, code } })).statusCode, 200);
    const t2 = json(await ceremony("key_login", acct.label, acct.key)).ticket;
    assert.equal(
      (await app.inject({ method: "POST", url: "/v1/auth/2fa/verify", payload: { ticket: t2, code } })).statusCode,
      401,
      "the same code signed in twice",
    );
  });

  it("kills a ticket after five wrong codes", async () => {
    const acct = await registered();
    const { secret } = await enableTwoFactor(acct.cookie);
    const ticket = json(await ceremony("key_login", acct.label, acct.key)).ticket;
    for (let i = 0; i < 5; i++) {
      await app.inject({ method: "POST", url: "/v1/auth/2fa/verify", payload: { ticket, code: String(100000 + i) } });
    }
    const late = await app.inject({ method: "POST", url: "/v1/auth/2fa/verify", payload: { ticket, code: totp(secret, 1) } });
    assert.equal(late.statusCode, 410, "a ticket survived five wrong guesses");
  });

  it("accepts each recovery code exactly once", async () => {
    const acct = await registered();
    const { recoveryCodes } = await enableTwoFactor(acct.cookie);
    assert.equal(recoveryCodes.length, 10);
    const t1 = json(await ceremony("key_login", acct.label, acct.key)).ticket;
    const used = await app.inject({ method: "POST", url: "/v1/auth/2fa/verify", payload: { ticket: t1, code: recoveryCodes[0] } });
    assert.equal(used.statusCode, 200, used.body);
    assert.equal(json(used).usedRecoveryCode, true);
    const t2 = json(await ceremony("key_login", acct.label, acct.key)).ticket;
    const reuse = await app.inject({ method: "POST", url: "/v1/auth/2fa/verify", payload: { ticket: t2, code: recoveryCodes[0] } });
    assert.equal(reuse.statusCode, 401, "a recovery code worked twice");
  });

  it("stores the secret encrypted and the recovery codes only as hashes", async () => {
    const acct = await registered();
    const { secret, recoveryCodes } = await enableTwoFactor(acct.cookie);
    const raw = Buffer.from(secret);
    await asOwner(async (c) => {
      const s = (await c.query(`SELECT secret_enc FROM account_two_factor WHERE user_id = $1`, [acct.userId])).rows[0].secret_enc;
      assert.ok(!s.includes(raw), "the authenticator secret is stored in the clear");
      const codes = (await c.query(`SELECT code_hash FROM account_recovery_codes WHERE user_id = $1`, [acct.userId])).rows;
      assert.equal(codes.length, 10);
      for (const { code_hash } of codes) for (const rc of recoveryCodes) assert.ok(!code_hash.includes(Buffer.from(rc)));
    });
  });

  it("needs a current code to turn it off", async () => {
    const acct = await registered();
    const { secret } = await enableTwoFactor(acct.cookie);
    const no = await app.inject({ method: "POST", url: "/v1/auth/2fa/disable", headers: { cookie: acct.cookie }, payload: { code: "000000" } });
    assert.equal(no.statusCode, 401, "a stolen session turned two-step sign-in off");
    const yes = await app.inject({ method: "POST", url: "/v1/auth/2fa/disable", headers: { cookie: acct.cookie }, payload: { code: totp(secret, 1) } });
    assert.equal(yes.statusCode, 200, yes.body);
    const login = await ceremony("key_login", acct.label, acct.key);
    assert.ok(cookieOf(login), "sign-in still asked for a second step after it was turned off");
  });

  it("leaves accounts without it signing in as before", async () => {
    const acct = await registered();
    const login = await ceremony("key_login", acct.label, acct.key);
    assert.equal(login.statusCode, 200);
    assert.ok(cookieOf(login));
    assert.equal(json(login).twoFactorRequired, undefined);
  });
});
