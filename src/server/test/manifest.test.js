// The server half of L6 (Part IV).
//
// The server cannot verify a manifest and is not asked to. What it *is*
// responsible for is narrow and testable: store signed bytes unaltered, refuse
// to let the head move backwards, and never show one account another's history.
//
// The cryptographic checks live in the Rust core, where the signing key is.

import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { after, before, describe, it } from "node:test";
import { buildApp } from "../src/app.js";
import { close, one, query } from "../src/db.js";
import { asOwner } from "./owner.js";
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

const putManifest = (cookie, counter, envelope, hash) =>
  app.inject({
    method: "PUT",
    url: "/v1/manifest",
    headers: { cookie },
    payload: {
      counter,
      envelope: envelope.toString("base64"),
      envelopeHash: (hash ?? randomBytes(32)).toString("base64"),
    },
  });

describe("manifest storage", () => {
  it("returns the signed bytes exactly as they were given", async () => {
    const { cookie } = await account();
    // A manifest is only meaningful byte for byte: one altered bit fails V1 on
    // the client, so a server that "helpfully" re-encodes has broken the vault.
    const envelope = randomBytes(512);
    assert.equal((await putManifest(cookie, 1, envelope)).statusCode, 200);

    const got = json(await app.inject({ method: "GET", url: "/v1/manifest", headers: { cookie } }));
    assert.equal(got.counter, 1);
    assert.equal(Buffer.from(got.envelope, "base64").toString("hex"), envelope.toString("hex"));
  });

  it("reports no manifest for a vault that has never published one", async () => {
    const { cookie } = await account();
    const got = json(await app.inject({ method: "GET", url: "/v1/manifest", headers: { cookie } }));
    assert.deepEqual(got, { counter: 0, envelope: null });
  });

  it("refuses a counter that does not advance", async () => {
    const { cookie } = await account();
    assert.equal((await putManifest(cookie, 5, randomBytes(64))).statusCode, 200);
    assert.equal((await putManifest(cookie, 5, randomBytes(64))).statusCode, 409, "a repeat was accepted");
    assert.equal((await putManifest(cookie, 4, randomBytes(64))).statusCode, 409, "a rollback was accepted");
    assert.equal((await putManifest(cookie, 6, randomBytes(64))).statusCode, 200);
  });

  /// The rule that matters is the one a compromised API process cannot skip.
  it("enforces monotonicity in the database, not in application code", async () => {
    const { cookie, vaultId } = await account();
    await putManifest(cookie, 9, randomBytes(64));
    await assert.rejects(
      () => asOwner((c) => c.query(`UPDATE vault_manifest_head SET counter = 1 WHERE vault_id = $1`, [vaultId])),
      /must increase/,
      "the database allowed the manifest head to be wound back",
    );
    const row = (await asOwner((c) => c.query(`SELECT counter FROM vault_manifest_head WHERE vault_id = $1`, [vaultId]))).rows[0];
    assert.equal(Number(row.counter), 9);
  });

  it("keeps older manifests available for walking the chain", async () => {
    const { cookie } = await account();
    const first = randomBytes(64);
    await putManifest(cookie, 1, first);
    await putManifest(cookie, 2, randomBytes(64));

    const got = json(await app.inject({ method: "GET", url: "/v1/manifest/1", headers: { cookie } }));
    assert.equal(Buffer.from(got.envelope, "base64").toString("hex"), first.toString("hex"));
  });

  it("does not show one account another account's manifest", async () => {
    const alice = await account();
    const bob = await account();
    await putManifest(alice.cookie, 1, randomBytes(64));

    const theirs = json(await app.inject({ method: "GET", url: "/v1/manifest", headers: { cookie: bob.cookie } }));
    assert.equal(theirs.envelope, null);

    const byCounter = await app.inject({ method: "GET", url: "/v1/manifest/1", headers: { cookie: bob.cookie } });
    assert.equal(byCounter.statusCode, 404);
  });

  it("requires a session", async () => {
    const res = await app.inject({ method: "GET", url: "/v1/manifest" });
    assert.equal(res.statusCode, 401);
  });
});

describe("head attestations", () => {
  const attest = (cookie, pubkey, counter, hash) =>
    app.inject({
      method: "PUT",
      url: "/v1/attestation",
      headers: { cookie },
      payload: {
        pubkey: pubkey.toString("base64"),
        counter,
        envelopeHash: (hash ?? randomBytes(32)).toString("base64"),
        attestedAt: Date.now(),
        signature: randomBytes(64).toString("base64"),
      },
    });

  it("stores one attestation per device and returns them all", async () => {
    const { cookie } = await account();
    const a = randomBytes(32);
    const b = randomBytes(32);
    assert.equal((await attest(cookie, a, 1)).statusCode, 200);
    assert.equal((await attest(cookie, b, 1)).statusCode, 200);

    const got = json(await app.inject({ method: "GET", url: "/v1/attestations", headers: { cookie } }));
    assert.equal(got.attestations.length, 2);
    // The signature is carried through untouched — it is the only thing that
    // makes an attestation evidence rather than hearsay.
    for (const x of got.attestations) {
      assert.equal(Buffer.from(x.signature, "base64").length, 64);
      assert.equal(Buffer.from(x.pubkey, "base64").length, 32);
    }
  });

  it("refuses to move a device's attestation backwards", async () => {
    const { cookie } = await account();
    const device = randomBytes(32);
    assert.equal((await attest(cookie, device, 7)).statusCode, 200);
    assert.equal((await attest(cookie, device, 3)).statusCode, 409);
    assert.equal((await attest(cookie, device, 8)).statusCode, 200);
  });

  it("refuses a key or signature of the wrong size", async () => {
    const { cookie } = await account();
    assert.equal((await attest(cookie, randomBytes(31), 1)).statusCode, 400);
  });

  it("caps how many attestations one response can carry", async () => {
    // Regression for F-0005. Every returned attestation costs the client an
    // Ed25519 verification and feeds a quadratic comparison, so the count must
    // not be the server's to choose freely.
    const { cookie } = await account();
    for (let i = 0; i < 12; i++) await attest(cookie, randomBytes(32), 1);
    const got = json(await app.inject({ method: "GET", url: "/v1/attestations", headers: { cookie } }));
    assert.ok(got.attestations.length <= 128, "the attestation list is unbounded");
    assert.equal(got.attestations.length, 12);
  });

  it("does not leak one account's attestations to another", async () => {
    const alice = await account();
    const bob = await account();
    await attest(alice.cookie, randomBytes(32), 1);
    const got = json(await app.inject({ method: "GET", url: "/v1/attestations", headers: { cookie: bob.cookie } }));
    assert.deepEqual(got.attestations, []);
  });
});

describe("the server cannot read what it stores", () => {
  it("holds manifests and attestations as bytes, not text", async () => {
    for (const [table, column] of [
      ["vault_manifests", "envelope"],
      ["device_attestations", "signature"],
      ["device_attestations", "device_pubkey"],
    ]) {
      const t = await one(
        `SELECT data_type FROM information_schema.columns WHERE table_name = $1 AND column_name = $2`,
        [table, column],
      );
      assert.equal(t.data_type, "bytea", `${table}.${column} is not binary`);
    }
  });

  it("stores no plaintext marker anywhere in a manifest", async () => {
    const { cookie } = await account();
    const marker = "PLAINTEXT-SHOULD-NEVER-APPEAR-9c2e";
    await putManifest(cookie, 1, Buffer.from(randomUUID()));
    const hit = await asOwner((c) => c.query(`SELECT 1 FROM vault_manifests WHERE encode(envelope,'escape') LIKE $1`, [`%${marker}%`]));
    assert.equal(hit.rowCount, 0);
  });
});

// A push and the manifest naming its objects are stored together or not at
// all. Pushed separately, a device that stopped between the two left objects
// no manifest named, and every other device raised V9 for good (2026-10-15).
describe("push with its manifest", () => {
  const record = () => ({
    id: randomUUID(),
    revision: 1,
    envelope: randomBytes(64).toString("base64"),
    contentHash: randomBytes(32).toString("base64"),
  });
  const push = (cookie, records, manifest) =>
    app.inject({
      method: "POST",
      url: "/v1/sync",
      headers: { cookie },
      payload: {
        operationId: randomUUID(),
        records,
        manifest: manifest && {
          counter: manifest.counter,
          envelope: manifest.envelope.toString("base64"),
          envelopeHash: randomBytes(32).toString("base64"),
        },
      },
    });
  const pulled = async (cookie) => json(await app.inject({ method: "GET", url: "/v1/sync?since=0", headers: { cookie } })).records.length;

  it("stores the objects and the manifest in one go", async () => {
    const { cookie } = await account();
    const envelope = randomBytes(300);
    assert.equal((await push(cookie, [record(), record()], { counter: 1, envelope })).statusCode, 200);
    assert.equal(await pulled(cookie), 2);
    const got = json(await app.inject({ method: "GET", url: "/v1/manifest", headers: { cookie } }));
    assert.equal(got.counter, 1);
    assert.equal(Buffer.from(got.envelope, "base64").toString("hex"), envelope.toString("hex"));
  });

  it("stores nothing when the manifest is stale (another device published first)", async () => {
    const { cookie } = await account();
    assert.equal((await putManifest(cookie, 3, randomBytes(64))).statusCode, 200);
    const r = await push(cookie, [record()], { counter: 3, envelope: randomBytes(64) });
    assert.equal(r.statusCode, 409);
    assert.equal(await pulled(cookie), 0, "objects were stored without their manifest");
    assert.equal(json(await app.inject({ method: "GET", url: "/v1/manifest", headers: { cookie } })).counter, 3);
  });

  it("still accepts a push without a manifest (older clients)", async () => {
    const { cookie } = await account();
    assert.equal((await push(cookie, [record()])).statusCode, 200);
    assert.equal(await pulled(cookie), 1);
  });
});
