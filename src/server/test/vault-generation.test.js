// GET /v1/vault/generation: the routine "has the key changed?" check.
// It must not hand out the header (that stays behind GET /v1/vault and its
// per-account limit), and asking it often must not lock anyone out
// (found 2026-10-13: routine checks used up the header limit in seconds).

import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { after, before, describe, it } from "node:test";

process.env.SNS_REGISTER_LIMIT_PER_HOUR ??= "500";
process.env.SNS_ACCOUNT_KEY_LIMIT ??= "200";
const { buildApp } = await import("../src/app.js");
const { close, query } = await import("../src/db.js");

let app;
const created = [];

before(async () => {
  app = await buildApp();
  await app.ready();
});

after(async () => {
  for (const id of created) await query(`DELETE FROM users WHERE id = $1`, [id]);
  await app.close();
  await close();
});

const json = (r) => JSON.parse(r.body);

// Same message shape as accountkey.test.js (and core/src/identity.rs).
const SIGN_DOMAIN = Buffer.from("sns_vault/v1/account-auth\0", "latin1");
function message(label, challengeB64) {
  const name = Buffer.from(label, "utf8");
  return Buffer.concat([SIGN_DOMAIN, Buffer.from([1, name.length]), name, Buffer.from(challengeB64, "base64")]);
}

async function accountWithVault() {
  const label = `tgen${randomBytes(5).toString("hex")}`;
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const o = json(await app.inject({ method: "POST", url: "/v1/auth/key/options", payload: { label, purpose: "key_register" } }));
  const r = await app.inject({
    method: "POST",
    url: "/v1/auth/key/register",
    payload: {
      challengeId: o.challengeId,
      label,
      signature: sign(null, message(label, o.challenge), privateKey).toString("base64"),
      publicKey: publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64"),
    },
  });
  assert.equal(r.statusCode, 200, r.body);
  created.push(json(r).userId);
  const raw = r.headers["set-cookie"];
  const cookie = (Array.isArray(raw) ? raw[0] : raw).split(";")[0];
  const v = await app.inject({
    method: "POST",
    url: "/v1/vault",
    headers: { cookie },
    payload: { formatVersion: 1, keyGeneration: 3, header: randomBytes(64).toString("base64") },
  });
  assert.equal(v.statusCode, 200, v.body);
  return cookie;
}

describe("vault generation check", () => {
  it("needs a session", async () => {
    const r = await app.inject({ method: "GET", url: "/v1/vault/generation" });
    assert.equal(r.statusCode, 401);
  });

  it("returns the generation and never the header", async () => {
    const cookie = await accountWithVault();
    const r = await app.inject({ method: "GET", url: "/v1/vault/generation", headers: { cookie } });
    assert.equal(r.statusCode, 200);
    const body = json(r);
    assert.equal(body.keyGeneration, 3);
    assert.deepEqual(Object.keys(body).sort(), ["keyGeneration", "vaultId"]);
  });

  it("can be asked often without using up the header download limit", async () => {
    const cookie = await accountWithVault();
    for (let i = 0; i < 40; i++) {
      const r = await app.inject({ method: "GET", url: "/v1/vault/generation", headers: { cookie } });
      assert.equal(r.statusCode, 200, `check ${i + 1}`);
    }
    // The header itself is still there for the device that needs it.
    const h = await app.inject({ method: "GET", url: "/v1/vault", headers: { cookie } });
    assert.equal(h.statusCode, 200);
    assert.ok(json(h).header);
  });

  it("the header download keeps its per-account limit", async () => {
    const cookie = await accountWithVault();
    let refused = false;
    for (let i = 0; i < 25 && !refused; i++) {
      const r = await app.inject({ method: "GET", url: "/v1/vault", headers: { cookie } });
      refused = r.statusCode === 429;
    }
    assert.ok(refused, "header downloads must still be limited");
  });
});
