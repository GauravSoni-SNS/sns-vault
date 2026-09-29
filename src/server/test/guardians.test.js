// L7 server half: device enrolment, guardian pairing and the relay.
//
// The server is not trusted with any decision here — the signed manifest is —
// so what is tested is narrow: guardian sessions reach nothing but the relay
// and the manifest; the relay enforces expiry, addressing and single use; and
// nothing crosses between accounts.

import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { after, before, describe, it } from "node:test";
import { buildApp } from "../src/app.js";
import { close, query } from "../src/db.js";
import { SoftAuthenticator } from "./authenticator.js";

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
  const line = Array.isArray(raw) ? raw[0] : raw;
  return line ? line.split(";")[0] : null;
};
const hex32 = () => randomBytes(32).toString("hex");

async function account() {
  const auth = new SoftAuthenticator();
  const opts = json(await app.inject({ method: "POST", url: "/v1/auth/register/options", payload: {} }));
  created.push(opts.userId);
  const reg = await app.inject({
    method: "POST",
    url: "/v1/auth/register/verify",
    payload: { challengeId: opts.challengeId, response: auth.register(opts.options.challenge) },
  });
  const cookie = cookieOf(reg);
  await app.inject({
    method: "POST",
    url: "/v1/vault",
    headers: { cookie },
    payload: { formatVersion: 1, keyGeneration: 1, header: randomBytes(141).toString("base64") },
  });
  const vault = json(await app.inject({ method: "GET", url: "/v1/vault", headers: { cookie } }));
  return { cookie, vaultId: vault.vaultId };
}

/** Pair a guardian and return its session cookie and key. */
async function pairGuardian(owner) {
  const open = json(
    await app.inject({
      method: "POST",
      url: "/v1/guardian-pairings",
      headers: { cookie: owner.cookie },
      payload: { deviceSignPub: hex32(), deviceDhPub: hex32(), vaultId: owner.vaultId, identityPub: hex32() },
    }),
  );
  const guardianSignPub = hex32();
  const redeem = await app.inject({
    method: "POST",
    url: "/v1/guardian-pairings/redeem",
    payload: { code: open.code, guardianSignPub, guardianDhPub: hex32() },
  });
  assert.equal(redeem.statusCode, 200, redeem.body);
  return { cookie: cookieOf(redeem), guardianSignPub, pairingId: open.id, code: open.code };
}

describe("a guardian session", () => {
  /// The property everything else rests on: a guardian never holds the vault.
  /// Its session must be refused by every route that serves vault material.
  it("cannot reach the vault header, records, files or account operations", async () => {
    const owner = await account();
    const g = await pairGuardian(owner);

    for (const [method, url] of [
      ["GET", "/v1/vault"],
      ["GET", "/v1/sync?since=0"],
      ["POST", "/v1/sync"],
      ["PUT", "/v1/vault/header"],
      ["PUT", "/v1/manifest"],
      ["GET", "/v1/enrolments"],
      ["POST", "/v1/guardian-pairings"],
      ["POST", "/v1/relay/requests"],
      ["GET", "/v1/attestations"],
    ]) {
      const res = await app.inject({ method, url, headers: { cookie: g.cookie }, payload: method === "GET" ? undefined : {} });
      assert.equal(res.statusCode, 403, `a guardian session reached ${method} ${url} (${res.statusCode})`);
    }
  });

  it("can read the signed manifest, which it needs to check requesters", async () => {
    const owner = await account();
    const g = await pairGuardian(owner);
    const res = await app.inject({ method: "GET", url: "/v1/manifest", headers: { cookie: g.cookie } });
    assert.equal(res.statusCode, 200);
  });

  it("does not count as signed in to the vault", async () => {
    const owner = await account();
    const g = await pairGuardian(owner);
    const s = json(await app.inject({ method: "GET", url: "/v1/auth/session", headers: { cookie: g.cookie } }));
    assert.deepEqual(s, { authenticated: false, guardian: true });
  });
});

describe("guardian pairing", () => {
  it("a code works once, and only while it is live", async () => {
    const owner = await account();
    const g = await pairGuardian(owner);
    const again = await app.inject({
      method: "POST",
      url: "/v1/guardian-pairings/redeem",
      payload: { code: g.code, guardianSignPub: hex32(), guardianDhPub: hex32() },
    });
    assert.equal(again.statusCode, 400, "a pairing code was redeemed twice");
  });

  it("refuses a wrong code with the same answer as a used one", async () => {
    const res = await app.inject({
      method: "POST",
      url: "/v1/guardian-pairings/redeem",
      payload: { code: "ZZZZ-ZZZZ", guardianSignPub: hex32(), guardianDhPub: hex32() },
    });
    assert.equal(res.statusCode, 400);
    assert.equal(json(res).message, "that code is not valid");
  });

  it("refuses an expired code", async () => {
    const owner = await account();
    const open = json(
      await app.inject({
        method: "POST",
        url: "/v1/guardian-pairings",
        headers: { cookie: owner.cookie },
        payload: { deviceSignPub: hex32(), deviceDhPub: hex32(), vaultId: owner.vaultId, identityPub: hex32() },
      }),
    );
    await query(`UPDATE guardian_pairings SET expires_at = now() - interval '1 second' WHERE id = $1`, [open.id]);
    const res = await app.inject({
      method: "POST",
      url: "/v1/guardian-pairings/redeem",
      payload: { code: open.code, guardianSignPub: hex32(), guardianDhPub: hex32() },
    });
    assert.equal(res.statusCode, 400);
  });

  it("will not open a pairing for an account that has no vault", async () => {
    const auth = new SoftAuthenticator();
    const opts = json(await app.inject({ method: "POST", url: "/v1/auth/register/options", payload: {} }));
    created.push(opts.userId);
    const reg = await app.inject({
      method: "POST",
      url: "/v1/auth/register/verify",
      payload: { challengeId: opts.challengeId, response: auth.register(opts.options.challenge) },
    });
    const res = await app.inject({
      method: "POST",
      url: "/v1/guardian-pairings",
      headers: { cookie: cookieOf(reg) },
      payload: { deviceSignPub: hex32(), deviceDhPub: hex32(), vaultId: randomUUID(), identityPub: hex32() },
    });
    assert.equal(res.statusCode, 404);
  });

  it("gives the vault device the guardian's keys so both can compute the SAS", async () => {
    const owner = await account();
    const g = await pairGuardian(owner);
    const p = json(
      await app.inject({ method: "GET", url: `/v1/guardian-pairings/${g.pairingId}`, headers: { cookie: owner.cookie } }),
    );
    assert.equal(p.status, "redeemed");
    assert.equal(p.guardianSignPub, g.guardianSignPub);
  });

  it("stores only a hash of the code", async () => {
    const owner = await account();
    const g = await pairGuardian(owner);
    const row = await query(`SELECT encode(code_hash,'escape') AS h FROM guardian_pairings WHERE id = $1`, [g.pairingId]);
    assert.ok(!row.rows[0].h.includes(g.code.replace("-", "")), "a pairing code was stored in the clear");
  });

  it("revoking a guardian ends its session immediately", async () => {
    const owner = await account();
    const g = await pairGuardian(owner);
    await app.inject({
      method: "POST",
      url: "/v1/guardians/revoke",
      headers: { cookie: owner.cookie },
      payload: { guardianSignPub: g.guardianSignPub },
    });
    const res = await app.inject({ method: "GET", url: "/v1/relay/inbox", headers: { cookie: g.cookie } });
    assert.equal(res.statusCode, 401);
  });
});

describe("the relay", () => {
  const send = (owner, guardianSignPub, requestId = randomUUID()) =>
    app.inject({
      method: "POST",
      url: "/v1/relay/requests",
      headers: { cookie: owner.cookie },
      payload: { requestId, guardianSignPub, sealed: randomBytes(200).toString("base64") },
    });

  it("delivers a request to its guardian and an answer back, once", async () => {
    const owner = await account();
    const g = await pairGuardian(owner);
    const requestId = randomUUID();
    assert.equal((await send(owner, g.guardianSignPub, requestId)).statusCode, 200);

    const inbox = json(await app.inject({ method: "GET", url: "/v1/relay/inbox", headers: { cookie: g.cookie } }));
    assert.equal(inbox.requests.length, 1);
    assert.equal(inbox.requests[0].requestId, requestId);
    assert.equal(inbox.recent.minute, 1);

    // Before the answer: waiting, not an error.
    const early = json(
      await app.inject({ method: "GET", url: `/v1/relay/requests/${requestId}/response`, headers: { cookie: owner.cookie } }),
    );
    assert.equal(early.status, "waiting");

    const answer = randomBytes(120).toString("base64");
    const r = await app.inject({
      method: "POST",
      url: `/v1/relay/requests/${requestId}/response`,
      headers: { cookie: g.cookie },
      payload: { sealed: answer },
    });
    assert.equal(r.statusCode, 200);

    const got = json(
      await app.inject({ method: "GET", url: `/v1/relay/requests/${requestId}/response`, headers: { cookie: owner.cookie } }),
    );
    assert.equal(got.status, "answered");
    assert.equal(got.sealed, answer);

    // Collected once. A second collection is not served.
    const again = await app.inject({ method: "GET", url: `/v1/relay/requests/${requestId}/response`, headers: { cookie: owner.cookie } });
    assert.equal(again.statusCode, 404, "an answer was collected twice");
  });

  it("refuses a second answer to the same request", async () => {
    const owner = await account();
    const g = await pairGuardian(owner);
    const requestId = randomUUID();
    await send(owner, g.guardianSignPub, requestId);
    const answer = () =>
      app.inject({
        method: "POST",
        url: `/v1/relay/requests/${requestId}/response`,
        headers: { cookie: g.cookie },
        payload: { sealed: randomBytes(64).toString("base64") },
      });
    assert.equal((await answer()).statusCode, 200);
    assert.equal((await answer()).statusCode, 404);
  });

  it("refuses a reused request id", async () => {
    const owner = await account();
    const g = await pairGuardian(owner);
    const requestId = randomUUID();
    assert.equal((await send(owner, g.guardianSignPub, requestId)).statusCode, 200);
    assert.equal((await send(owner, g.guardianSignPub, requestId)).statusCode, 409);
  });

  it("does not show a guardian requests addressed to another guardian", async () => {
    const owner = await account();
    const g1 = await pairGuardian(owner);
    const g2 = await pairGuardian(owner);
    await send(owner, g1.guardianSignPub);
    const inbox = json(await app.inject({ method: "GET", url: "/v1/relay/inbox", headers: { cookie: g2.cookie } }));
    assert.equal(inbox.requests.length, 0);
  });

  it("lets an expired request neither be seen nor answered", async () => {
    const owner = await account();
    const g = await pairGuardian(owner);
    const requestId = randomUUID();
    await send(owner, g.guardianSignPub, requestId);
    await query(`UPDATE relay_messages SET expires_at = now() - interval '1 second' WHERE id = $1`, [requestId]);

    const inbox = json(await app.inject({ method: "GET", url: "/v1/relay/inbox", headers: { cookie: g.cookie } }));
    assert.equal(inbox.requests.length, 0, "an expired request was delivered");
    const r = await app.inject({
      method: "POST",
      url: `/v1/relay/requests/${requestId}/response`,
      headers: { cookie: g.cookie },
      payload: { sealed: randomBytes(64).toString("base64") },
    });
    assert.equal(r.statusCode, 404, "an expired request was answered");
  });

  it("keeps each account's relay to itself", async () => {
    const a = await account();
    const b = await account();
    const gb = await pairGuardian(b);
    const requestId = randomUUID();
    // Account A addresses B's guardian. It is stored under A, so B's guardian —
    // bound to B — never sees it.
    await send(a, gb.guardianSignPub, requestId);
    const inbox = json(await app.inject({ method: "GET", url: "/v1/relay/inbox", headers: { cookie: gb.cookie } }));
    assert.equal(inbox.requests.length, 0);
    const peek = await app.inject({ method: "GET", url: `/v1/relay/requests/${requestId}/response`, headers: { cookie: b.cookie } });
    assert.equal(peek.statusCode, 404);
  });

  it("stores requests and answers as bytes it cannot read", async () => {
    const t = await query(
      `SELECT column_name, data_type FROM information_schema.columns
        WHERE table_name = 'relay_messages' AND column_name IN ('request', 'response')`,
    );
    for (const c of t.rows) assert.equal(c.data_type, "bytea");
  });
});

describe("device enrolment", () => {
  it("runs pending → claimed → approved, and shows both sides the other's keys", async () => {
    const owner = await account();
    const joiner = { signPub: hex32(), dhPub: hex32(), platform: "web", nonce: randomBytes(16).toString("hex") };
    const { id } = json(
      await app.inject({ method: "POST", url: "/v1/enrolments", headers: { cookie: owner.cookie }, payload: joiner }),
    );

    const list = json(await app.inject({ method: "GET", url: "/v1/enrolments", headers: { cookie: owner.cookie } }));
    assert.equal(list.enrolments.length, 1);
    assert.equal(list.enrolments[0].signPub, joiner.signPub);

    const approver = { approverSignPub: hex32(), approverDhPub: hex32() };
    assert.equal(
      (await app.inject({ method: "POST", url: `/v1/enrolments/${id}/claim`, headers: { cookie: owner.cookie }, payload: approver }))
        .statusCode,
      200,
    );
    const seen = json(await app.inject({ method: "GET", url: `/v1/enrolments/${id}`, headers: { cookie: owner.cookie } }));
    assert.equal(seen.approverSignPub, approver.approverSignPub);
    assert.equal(seen.nonce, joiner.nonce);

    const done = await app.inject({
      method: "POST",
      url: `/v1/enrolments/${id}/complete`,
      headers: { cookie: owner.cookie },
      payload: { status: "approved" },
    });
    assert.equal(done.statusCode, 200);
    const after = json(await app.inject({ method: "GET", url: "/v1/enrolments", headers: { cookie: owner.cookie } }));
    assert.equal(after.enrolments.length, 0, "a completed enrolment is still listed as waiting");
  });

  it("keeps one account's enrolments from another", async () => {
    const a = await account();
    const b = await account();
    const { id } = json(
      await app.inject({
        method: "POST",
        url: "/v1/enrolments",
        headers: { cookie: a.cookie },
        payload: { signPub: hex32(), dhPub: hex32(), platform: "web", nonce: randomBytes(16).toString("hex") },
      }),
    );
    const res = await app.inject({ method: "GET", url: `/v1/enrolments/${id}`, headers: { cookie: b.cookie } });
    assert.equal(res.statusCode, 404);
  });

  it("refuses keys and nonces of the wrong size", async () => {
    const owner = await account();
    const res = await app.inject({
      method: "POST",
      url: "/v1/enrolments",
      headers: { cookie: owner.cookie },
      payload: { signPub: "abcd", dhPub: hex32(), platform: "web", nonce: "00" },
    });
    assert.equal(res.statusCode, 400);
  });
});
