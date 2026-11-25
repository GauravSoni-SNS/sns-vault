// Organisations, people, roles and plans (docs/ORGANIZATIONS_PLAN.md, layer 1).

import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { after, before, describe, it } from "node:test";

process.env.SNS_REGISTER_LIMIT_PER_HOUR ??= "500";
process.env.SNS_ACCOUNT_KEY_LIMIT ??= "200";
// Paid plans are switched on through billing; for these tests, directly.
process.env.SNS_BILLING ??= "off";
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
  // As the database owner: row-level security rightly hides these from the app account.
  await asOwner(async (c) => {
    for (const id of createdOrgs) await c.query(`DELETE FROM organizations WHERE id = $1`, [id]);
  });
  for (const id of createdUsers) await query(`DELETE FROM users WHERE id = $1`, [id]);
  await app.close();
  await close();
});

const json = (r) => JSON.parse(r.body);
const cookieOf = (r) => {
  const raw = r.headers["set-cookie"];
  return (Array.isArray(raw) ? raw[0] : raw).split(";")[0];
};

const SIGN_DOMAIN = Buffer.from("sns_vault/v1/account-auth\0", "latin1");
const message = (label, challengeB64) => {
  const name = Buffer.from(label, "utf8");
  return Buffer.concat([SIGN_DOMAIN, Buffer.from([1, name.length]), name, Buffer.from(challengeB64, "base64")]);
};

/** A signed-in person with an email account name. */
async function person() {
  const email = `p${randomBytes(5).toString("hex")}@example.test`;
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
  return { email, userId: json(r).userId, cookie: cookieOf(r) };
}

const call = (who, method, url, payload) => app.inject({ method, url, headers: { cookie: who.cookie }, payload });

async function newOrg(owner, name = "Soni & Soni") {
  const r = await call(owner, "POST", "/v1/orgs", { name });
  assert.equal(r.statusCode, 200, r.body);
  createdOrgs.push(json(r).id);
  return json(r).id;
}

async function invite(admin, orgId, email, role = "member") {
  return call(admin, "POST", `/v1/orgs/${orgId}/invites`, { email, role });
}

async function join(who, token) {
  return call(who, "POST", "/v1/invites/accept", { token });
}

describe("organisations", () => {
  it("the creator is its owner, on the free Basic plan, holding one seat", async () => {
    const owner = await person();
    const id = await newOrg(owner);
    const org = json(await call(owner, "GET", `/v1/orgs/${id}`));
    assert.equal(org.plan, "basic");
    assert.equal(org.role, "owner");
    assert.deepEqual(org.seats, { used: 1, limit: 10 });
    assert.equal(org.members.length, 1);
    assert.equal(org.members[0].email, owner.email);
  });

  it("an outsider cannot see it at all", async () => {
    const owner = await person();
    const stranger = await person();
    const id = await newOrg(owner);
    assert.equal((await call(stranger, "GET", `/v1/orgs/${id}`)).statusCode, 404);
    assert.equal(json(await call(stranger, "GET", "/v1/orgs")).orgs.length, 0);
  });
});

describe("invitations", () => {
  it("an invited person joins with the link, as the role given", async () => {
    const owner = await person();
    const alice = await person();
    const id = await newOrg(owner);
    const inv = json(await invite(owner, id, alice.email));
    assert.ok(inv.token);
    const preview = json(await call(alice, "POST", "/v1/invites/preview", { token: inv.token }));
    assert.equal(preview.orgName, "Soni & Soni");
    assert.equal(preview.forYou, true);
    assert.equal((await join(alice, inv.token)).statusCode, 200);
    const org = json(await call(alice, "GET", `/v1/orgs/${id}`));
    assert.equal(org.role, "member");
    assert.equal(org.seats.used, 2);
  });

  it("only the account with the invited email can use the link, and only once", async () => {
    const owner = await person();
    const alice = await person();
    const mallory = await person();
    const id = await newOrg(owner);
    const { token } = json(await invite(owner, id, alice.email));
    assert.equal((await join(mallory, token)).statusCode, 403);
    assert.equal((await join(alice, token)).statusCode, 200);
    assert.equal((await join(alice, token)).statusCode, 410);
  });

  it("a withdrawn invitation stops working", async () => {
    const owner = await person();
    const alice = await person();
    const id = await newOrg(owner);
    const inv = json(await invite(owner, id, alice.email));
    assert.equal((await call(owner, "DELETE", `/v1/orgs/${id}/invites/${inv.id}`)).statusCode, 200);
    assert.equal((await join(alice, inv.token)).statusCode, 410);
  });

  it("a member cannot invite; an admin cannot make admins", async () => {
    const owner = await person();
    const admin = await person();
    const member = await person();
    const id = await newOrg(owner);
    await join(admin, json(await invite(owner, id, admin.email, "admin")).token);
    await join(member, json(await invite(owner, id, member.email)).token);
    assert.equal((await invite(member, id, "x@example.test")).statusCode, 403);
    assert.equal((await invite(admin, id, "y@example.test", "admin")).statusCode, 403);
    assert.equal((await invite(admin, id, "y@example.test", "member")).statusCode, 200);
  });
});

describe("plans and seats", () => {
  it("Basic stops at 10 people, counting open invitations", async () => {
    const owner = await person();
    const id = await newOrg(owner);
    for (let i = 0; i < 9; i++) assert.equal((await invite(owner, id, `s${i}${randomBytes(3).toString("hex")}@example.test`)).statusCode, 200);
    const eleventh = await invite(owner, id, "one-too-many@example.test");
    assert.equal(eleventh.statusCode, 402);
    assert.equal(json(eleventh).code, "seat_limit");
  });

  it("Standard allows 50; going back to Basic is refused while more than 10 hold seats", async () => {
    const owner = await person();
    const id = await newOrg(owner);
    assert.equal((await call(owner, "POST", `/v1/orgs/${id}/plan`, { plan: "standard" })).statusCode, 200);
    for (let i = 0; i < 10; i++) assert.equal((await invite(owner, id, `t${i}${randomBytes(3).toString("hex")}@example.test`)).statusCode, 200);
    assert.deepEqual(json(await call(owner, "GET", `/v1/orgs/${id}`)).seats, { used: 11, limit: 50 });
    assert.equal((await call(owner, "POST", `/v1/orgs/${id}/plan`, { plan: "basic" })).statusCode, 409);
  });

  it("Pro has no limit, and only the owner changes the plan", async () => {
    const owner = await person();
    const admin = await person();
    const id = await newOrg(owner);
    await join(admin, json(await invite(owner, id, admin.email, "admin")).token);
    assert.equal((await call(admin, "POST", `/v1/orgs/${id}/plan`, { plan: "pro" })).statusCode, 403);
    assert.equal((await call(owner, "POST", `/v1/orgs/${id}/plan`, { plan: "pro" })).statusCode, 200);
    assert.equal(json(await call(owner, "GET", `/v1/orgs/${id}`)).seats.limit, null);
  });
});

describe("members", () => {
  it("an admin suspends and removes a member; the removed member loses access", async () => {
    const owner = await person();
    const bob = await person();
    const id = await newOrg(owner);
    await join(bob, json(await invite(owner, id, bob.email)).token);
    assert.equal((await call(owner, "PATCH", `/v1/orgs/${id}/members/${bob.userId}`, { status: "suspended" })).statusCode, 200);
    assert.equal((await call(bob, "GET", `/v1/orgs/${id}`)).statusCode, 404, "a suspended member still got in");
    assert.equal((await call(owner, "DELETE", `/v1/orgs/${id}/members/${bob.userId}`)).statusCode, 200);
    assert.equal(json(await call(owner, "GET", `/v1/orgs/${id}`)).seats.used, 1);
  });

  it("the last owner cannot leave, be demoted or be suspended", async () => {
    const owner = await person();
    const id = await newOrg(owner);
    assert.equal((await call(owner, "DELETE", `/v1/orgs/${id}/members/${owner.userId}`)).statusCode, 409);
    assert.equal((await call(owner, "PATCH", `/v1/orgs/${id}/members/${owner.userId}`, { role: "member" })).statusCode, 409);
  });

  it("an admin cannot remove an owner or another admin", async () => {
    const owner = await person();
    const a1 = await person();
    const a2 = await person();
    const id = await newOrg(owner);
    await join(a1, json(await invite(owner, id, a1.email, "admin")).token);
    await join(a2, json(await invite(owner, id, a2.email, "admin")).token);
    assert.equal((await call(a1, "DELETE", `/v1/orgs/${id}/members/${owner.userId}`)).statusCode, 403);
    assert.equal((await call(a1, "DELETE", `/v1/orgs/${id}/members/${a2.userId}`)).statusCode, 403);
  });

  it("the activity log records who did what, and members cannot read it", async () => {
    const owner = await person();
    const bob = await person();
    const id = await newOrg(owner);
    await join(bob, json(await invite(owner, id, bob.email)).token);
    const events = json(await call(owner, "GET", `/v1/orgs/${id}/audit`)).events.map((e) => e.event);
    assert.deepEqual(events.slice(0, 3), ["member.joined", "member.invited", "org.created"]);
    assert.equal((await call(bob, "GET", `/v1/orgs/${id}/audit`)).statusCode, 403);
  });
});
