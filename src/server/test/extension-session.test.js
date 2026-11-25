// The browser extension's session is separate from the website's
// (SAVE_AND_FILL_PLAN.md §4.2): its own cookie, chosen by the request's
// extension origin, and only an allow-listed extension may connect at all.

import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { after, before, describe, it } from "node:test";

const WEB = "http://localhost:5173";
const EXT = "chrome-extension://abcdefghijklmnopabcdefghijklmnop";
const OTHER_EXT = "chrome-extension://ponmlkjihgfedcbaponmlkjihgfedcba";
const DESKTOP = "http://tauri.localhost";

// Config is read when the app module loads, so set the allow-list first.
process.env.ALLOWED_ORIGINS = `${WEB},${EXT},${DESKTOP}`;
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
const rawCookies = (r) => {
  const raw = r.headers["set-cookie"];
  return Array.isArray(raw) ? raw : raw ? [raw] : [];
};
const cookies = (r) => rawCookies(r).map((c) => c.split(";")[0]);
let lastRaw = [];

// Same message shape as accountkey.test.js (and core/src/identity.rs).
const SIGN_DOMAIN = Buffer.from("sns_vault/v1/account-auth\0", "latin1");
function message(label, challengeB64) {
  const name = Buffer.from(label, "utf8");
  return Buffer.concat([SIGN_DOMAIN, Buffer.from([1, name.length]), name, Buffer.from(challengeB64, "base64")]);
}

async function registerFrom(origin) {
  const label = `text${randomBytes(5).toString("hex")}`;
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const headers = { origin };
  const o = json(await app.inject({ method: "POST", url: "/v1/auth/key/options", headers, payload: { label, purpose: "key_register" } }));
  const r = await app.inject({
    method: "POST",
    url: "/v1/auth/key/register",
    headers,
    payload: {
      challengeId: o.challengeId,
      label,
      signature: sign(null, message(label, o.challenge), privateKey).toString("base64"),
      publicKey: publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64"),
    },
  });
  assert.equal(r.statusCode, 200, r.body);
  created.push(json(r).userId);
  lastRaw = rawCookies(r);
  return cookies(r);
}

const sessionOf = async (origin, cookie) =>
  json(await app.inject({ method: "GET", url: "/v1/auth/session", headers: { origin, cookie } })).authenticated;

describe("extension sessions", () => {
  it("a sign-in from the extension sets the extension's own cookie", async () => {
    const set = await registerFrom(EXT);
    assert.equal(set.length, 1);
    assert.match(set[0], /^sns_session_ext=/);
    assert.equal(await sessionOf(EXT, set[0]), true);
  });

  it("the extension's cookie is sent back cross-site (SameSite=None; Secure); the website's stays Lax", async () => {
    // The extension is never the same site as the server: a Lax cookie would be
    // stored and never sent, and the extension would look signed out.
    await registerFrom(EXT);
    assert.match(lastRaw[0], /SameSite=None/i);
    assert.match(lastRaw[0], /;\s*Secure/i);
    assert.match(lastRaw[0], /HttpOnly/i);
    await registerFrom(WEB);
    assert.match(lastRaw[0], /SameSite=Lax/i);
  });

  it("an extension GET without an Origin still uses the extension's session when it names itself", async () => {
    const ext = (await registerFrom(EXT))[0];
    const noOrigin = async (headers) =>
      json(await app.inject({ method: "GET", url: "/v1/auth/session", headers: { cookie: ext, ...headers } })).authenticated;
    assert.equal(await noOrigin({ "x-sns-client": "extension" }), true);
    // Without the header, or with a web Origin next to it, it is not the extension.
    assert.equal(await noOrigin({}), false);
    assert.equal(await noOrigin({ origin: WEB, "x-sns-client": "extension" }), false);
  });

  it("the desktop app gets its own cross-site cookie, which no other origin reads", async () => {
    const set = await registerFrom(DESKTOP);
    assert.match(set[0], /^sns_session_app=/);
    assert.match(lastRaw[0], /SameSite=None/i);
    assert.match(lastRaw[0], /;\s*Secure/i);
    assert.equal(await sessionOf(DESKTOP, set[0]), true);
    assert.equal(await sessionOf(WEB, set[0]), false);
    assert.equal(await sessionOf(EXT, set[0]), false);
  });

  it("a sign-in from the website sets the website's cookie", async () => {
    const set = await registerFrom(WEB);
    assert.match(set[0], /^sns_session=/);
    assert.equal(await sessionOf(WEB, set[0]), true);
  });

  it("neither one's cookie signs in the other", async () => {
    const ext = (await registerFrom(EXT))[0];
    const web = (await registerFrom(WEB))[0];
    // The website never reads the extension's cookie, and the reverse.
    assert.equal(await sessionOf(WEB, ext), false);
    assert.equal(await sessionOf(EXT, web), false);
  });

  it("signing out of the extension clears only the extension's cookie", async () => {
    const ext = (await registerFrom(EXT))[0];
    const r = await app.inject({ method: "POST", url: "/v1/auth/logout", headers: { origin: EXT, cookie: ext } });
    assert.equal(r.statusCode, 200);
    // Cleared: the extension's cookie, emptied — and no other cookie touched.
    assert.deepEqual(cookies(r), ["sns_session_ext="]);
    assert.equal(await sessionOf(EXT, ext), false);
  });

  it("an extension that is not on the allow-list is refused", async () => {
    const r = await app.inject({ method: "GET", url: "/v1/auth/session", headers: { origin: OTHER_EXT } });
    assert.equal(r.statusCode, 403);
    assert.equal(r.headers["access-control-allow-origin"], undefined);
  });
});
