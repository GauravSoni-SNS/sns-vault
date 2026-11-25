// Shared vaults: who has access, and what the server lets each person do
// (docs/ORGANIZATIONS_PLAN.md, layer 2). The server never opens anything, so
// random bytes stand in for grants, names and items here; the cryptography is
// tested in the core (tests/shared_vaults.rs).

import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes, randomUUID, sign } from "node:crypto";
import { after, before, describe, it } from "node:test";

process.env.SNS_REGISTER_LIMIT_PER_HOUR ??= "500";
process.env.SNS_ACCOUNT_KEY_LIMIT ??= "200";
const { buildApp } = await import("../src/app.js");
const { close, query } = await import("../src/db.js");
const { asOwner } = await import("./owner.js");

let app;
const createdUsers = [];
const createdOrgs = [];

before(async () => {
  await query(`DELETE FROM rate_limits`);
  app = await buildApp();
  await app.ready();
});

after(async () => {
  await asOwner(async (c) => {
    for (const id of createdOrgs) await c.query(`DELETE FROM organizations WHERE id = $1`, [id]);
  });
  for (const id of createdUsers) await query(`DELETE FROM users WHERE id = $1`, [id]);
  await app.close();
  await close();
});

const json = (r) => JSON.parse(r.body);
const rnd = (n) => randomBytes(n).toString("base64");
const SIGN_DOMAIN = Buffer.from("sns_vault/v1/account-auth\0", "latin1");
const message = (label, ch) => {
  const name = Buffer.from(label, "utf8");
  return Buffer.concat([SIGN_DOMAIN, Buffer.from([1, name.length]), name, Buffer.from(ch, "base64")]);
};

async function person() {
  const email = `s${randomBytes(5).toString("hex")}@example.test`;
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const o = json(await app.inject({ method: "POST", url: "/v1/auth/key/options", payload: { label: email, purpose: "key_register" } }));
  const r = await app.inject({
    method: "POST",
    url: "/v1/auth/key/register",
    payload: {
      challengeId: o.challengeId,
      label: email,
      signature: sign(null, message(email, o.challenge), privateKey).toString("base64"),
      publicKey: publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64"),
    },
  });
  assert.equal(r.statusCode, 200, r.body);
  createdUsers.push(json(r).userId);
  const raw = r.headers["set-cookie"];
  const who = { email, userId: json(r).userId, cookie: (Array.isArray(raw) ? raw[0] : raw).split(";")[0] };
  await call(who, "PUT", "/v1/sharing-key", { publicKey: rnd(32) });
  return who;
}

const call = (who, method, url, payload) => app.inject({ method, url, headers: { cookie: who.cookie }, payload });

/** An organisation with an owner and the given extra people as members. */
async function team(...extra) {
  const owner = await person();
  const org = json(await call(owner, "POST", "/v1/orgs", { name: "Firm" })).id;
  createdOrgs.push(org);
  const members = [];
  for (const role of extra) {
    const p = await person();
    const { token } = json(await call(owner, "POST", `/v1/orgs/${org}/invites`, { email: p.email, role }));
    assert.equal((await call(p, "POST", "/v1/invites/accept", { token })).statusCode, 200);
    members.push(p);
  }
  return { owner, org, members };
}

async function newShared(owner, org) {
  const id = randomUUID();
  const r = await call(owner, "POST", `/v1/orgs/${org}/shared`, { id, nameSealed: rnd(80), grant: rnd(120) });
  assert.equal(r.statusCode, 200, r.body);
  return id;
}

const grant = (by, id, to, generation = 1, canManage = false) =>
  call(by, "POST", `/v1/shared/${id}/members`, { userId: to.userId, generation, grant: rnd(120), canManage });
const push = (who, id, items) => call(who, "POST", `/v1/shared/${id}/items`, { items });
const item = (over = {}) => ({ id: randomUUID(), revision: 1, keyGeneration: 1, envelope: rnd(200), ...over });

describe("shared vaults", () => {
  it("the creator sees it with their grant; a member not granted sees nothing", async () => {
    const { owner, org, members } = await team("member");
    const id = await newShared(owner, org);
    const mine = json(await call(owner, "GET", "/v1/shared")).shared;
    assert.equal(mine.length, 1);
    assert.equal(mine[0].canManage, true);
    assert.equal(mine[0].grants.length, 1);
    assert.equal(json(await call(members[0], "GET", "/v1/shared")).shared.length, 0);
    assert.equal((await call(members[0], "GET", `/v1/shared/${id}/items`)).statusCode, 404);
  });

  it("a plain member cannot create one", async () => {
    const { org, members } = await team("member");
    const r = await call(members[0], "POST", `/v1/orgs/${org}/shared`, { id: randomUUID(), nameSealed: rnd(80), grant: rnd(120) });
    assert.equal(r.statusCode, 403);
  });

  it("once granted, a member reads and writes items; revisions only move forward", async () => {
    const { owner, org, members } = await team("member");
    const [bob] = members;
    const id = await newShared(owner, org);
    assert.equal((await grant(owner, id, bob)).statusCode, 200);
    const it1 = item();
    assert.equal((await push(owner, id, [it1])).statusCode, 200);
    const seen = json(await call(bob, "GET", `/v1/shared/${id}/items`));
    assert.equal(seen.items.length, 1);
    assert.equal(seen.items[0].envelope, it1.envelope);
    assert.equal((await push(bob, id, [{ ...it1, revision: 2, envelope: rnd(200) }])).statusCode, 200);
    assert.equal((await push(owner, id, [{ ...it1, revision: 2, envelope: rnd(200) }])).statusCode, 409, "a stale revision overwrote a newer one");
    // Only what changed since the last read comes back.
    assert.equal(json(await call(bob, "GET", `/v1/shared/${id}/items?since=${seen.seq}`)).items.length, 1);
  });

  it("access can be given only to active members of the same organisation", async () => {
    const { owner, org } = await team();
    const outsider = await person();
    const id = await newShared(owner, org);
    assert.equal((await grant(owner, id, outsider)).statusCode, 403);
  });

  it("someone from another organisation cannot see it at all", async () => {
    const a = await team();
    const b = await team();
    const id = await newShared(a.owner, a.org);
    assert.equal((await call(b.owner, "GET", `/v1/shared/${id}/members`)).statusCode, 404);
    assert.equal((await push(b.owner, id, [item()])).statusCode, 404);
  });

  it("a member without the manage right cannot grant or revoke", async () => {
    const { owner, org, members } = await team("member", "member");
    const [bob, carol] = members;
    const id = await newShared(owner, org);
    await grant(owner, id, bob);
    assert.equal((await grant(bob, id, carol)).statusCode, 403);
    assert.equal((await call(bob, "DELETE", `/v1/shared/${id}/members/${owner.userId}`)).statusCode, 403);
  });

  it("revoking someone ends their access and marks the key for a change", async () => {
    const { owner, org, members } = await team("member");
    const [bob] = members;
    const id = await newShared(owner, org);
    await grant(owner, id, bob);
    assert.equal((await call(owner, "DELETE", `/v1/shared/${id}/members/${bob.userId}`)).statusCode, 200);
    assert.equal((await call(bob, "GET", `/v1/shared/${id}/items`)).statusCode, 404);
    assert.equal(json(await call(owner, "GET", `/v1/shared/${id}/members`)).rotationDue, true);
  });

  it("a key change re-seals every item, keeps only people who had access, and old-key writes stop", async () => {
    const { owner, org, members } = await team("member", "member");
    const [bob, carol] = members;
    const id = await newShared(owner, org);
    await grant(owner, id, bob);
    const it1 = item();
    await push(owner, id, [it1]);
    // Carol never had access: a key change cannot slip her in.
    const sneaky = await call(owner, "POST", `/v1/shared/${id}/rotate`, {
      generation: 2,
      nameSealed: rnd(80),
      grants: [{ userId: owner.userId, grant: rnd(120), canManage: true }, { userId: carol.userId, grant: rnd(120), canManage: false }],
      items: [{ id: it1.id, revision: 1, envelope: rnd(200) }],
    });
    assert.equal(sneaky.statusCode, 400);
    // Forgetting an item is refused: nothing may stay under the old key.
    const partial = await call(owner, "POST", `/v1/shared/${id}/rotate`, {
      generation: 2,
      nameSealed: rnd(80),
      grants: [{ userId: owner.userId, grant: rnd(120), canManage: true }],
      items: [],
    });
    assert.equal(partial.statusCode, 409);
    // Bob removed in the key change (no new grant for him).
    const ok = await call(owner, "POST", `/v1/shared/${id}/rotate`, {
      generation: 2,
      nameSealed: rnd(80),
      grants: [{ userId: owner.userId, grant: rnd(120), canManage: true }],
      items: [{ id: it1.id, revision: 1, envelope: rnd(200) }],
    });
    assert.equal(ok.statusCode, 200, ok.body);
    assert.equal((await call(bob, "GET", `/v1/shared/${id}/items`)).statusCode, 404, "dropped from the key change but still in");
    assert.equal((await push(owner, id, [item({ keyGeneration: 1 })])).statusCode, 409, "accepted an item under the old key");
    assert.equal((await push(owner, id, [item({ keyGeneration: 2 })])).statusCode, 200);
  });

  it("leaving the organisation ends shared access too", async () => {
    const { owner, org, members } = await team("member");
    const [bob] = members;
    const id = await newShared(owner, org);
    await grant(owner, id, bob);
    assert.equal((await call(owner, "DELETE", `/v1/orgs/${org}/members/${bob.userId}`)).statusCode, 200);
    assert.equal(json(await call(bob, "GET", "/v1/shared")).shared.length, 0);
    assert.equal(json(await call(owner, "GET", `/v1/shared/${id}/members`)).rotationDue, true);
  });

  it("a suspended member is shut out without losing their grant", async () => {
    const { owner, org, members } = await team("member");
    const [bob] = members;
    const id = await newShared(owner, org);
    await grant(owner, id, bob);
    await call(owner, "PATCH", `/v1/orgs/${org}/members/${bob.userId}`, { status: "suspended" });
    assert.equal((await call(bob, "GET", `/v1/shared/${id}/items`)).statusCode, 404);
    await call(owner, "PATCH", `/v1/orgs/${org}/members/${bob.userId}`, { status: "active" });
    assert.equal((await call(bob, "GET", `/v1/shared/${id}/items`)).statusCode, 200);
  });

  it("co-members' sharing keys are readable to members only", async () => {
    const { owner, org } = await team("member");
    const outsider = await person();
    const people = json(await call(owner, "GET", `/v1/orgs/${org}/sharing-keys`)).people;
    assert.equal(people.length, 2);
    assert.ok(people.every((p) => p.publicKey));
    assert.equal((await call(outsider, "GET", `/v1/orgs/${org}/sharing-keys`)).statusCode, 404);
  });
});
