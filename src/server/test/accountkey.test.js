// Account identity keys: the server half (Part III §1b).
//
// The client half — Argon2id over the passphrase, then HKDF to an Ed25519 seed —
// is tested in the Rust core, where it lives. What is tested here is everything
// the server is responsible for: that a signature is good for exactly one
// ceremony on exactly one account, that failures are indistinguishable from each
// other, and that the round trip works from a client holding nothing but a key
// it re-derived.

import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes, randomUUID, sign } from "node:crypto";
import { after, before, describe, it } from "node:test";
import { buildApp } from "../src/app.js";
import { close, one, query } from "../src/db.js";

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

/** Must match core/src/identity.rs. Built here independently, on purpose. */
const SIGN_DOMAIN = Buffer.from("sns_vault/v1/account-auth\0", "latin1");
const PURPOSE = { key_register: 1, key_login: 2 };

/** The client signs the NORMALIZED label, because that is what the server has. */
const fold = (label) => label.trim().toLowerCase();

function message(purpose, label, challengeB64) {
  const name = Buffer.from(fold(label), "utf8");
  return Buffer.concat([
    SIGN_DOMAIN,
    Buffer.from([PURPOSE[purpose], name.length]),
    name,
    Buffer.from(challengeB64, "base64"),
  ]);
}

/**
 * Stands in for the vault worker. In the real client the key comes out of
 * Argon2id over the passphrase; here it is generated, because what is under test
 * is what the server does with it.
 */
class Client {
  constructor() {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    this.publicKey = publicKey.export({ type: "spki", format: "der" }).subarray(-32);
    this.privateKey = privateKey;
  }
  sign(purpose, label, challengeB64) {
    return sign(null, message(purpose, label, challengeB64), this.privateKey).toString("base64");
  }
}

const options = (label, purpose) =>
  app.inject({ method: "POST", url: "/v1/auth/key/options", payload: { label, purpose } });

async function register(label, client = new Client()) {
  const o = json(await options(label, "key_register"));
  const res = await app.inject({
    method: "POST",
    url: "/v1/auth/key/register",
    payload: {
      challengeId: o.challengeId,
      label,
      publicKey: client.publicKey.toString("base64"),
      signature: client.sign("key_register", label, o.challenge),
    },
  });
  if (res.statusCode === 200) created.push(json(res).userId);
  return { res, client, opts: o };
}

async function login(label, client) {
  const o = json(await options(label, "key_login"));
  const res = await app.inject({
    method: "POST",
    url: "/v1/auth/key/verify",
    payload: { challengeId: o.challengeId, label, signature: client.sign("key_login", label, o.challenge) },
  });
  return { res, opts: o };
}

const uniq = () => `t${randomBytes(6).toString("hex")}`;

describe("account identity keys", () => {
  it("registers, signs in again, and round-trips a vault with nothing stored locally", async () => {
    const label = uniq();
    const { res: reg, client } = await register(label);
    assert.equal(reg.statusCode, 200, reg.body);

    // Device one publishes its vault header and pushes one encrypted record.
    const cookieA = cookieOf(reg);
    const header = randomBytes(141);
    await app.inject({
      method: "POST",
      url: "/v1/vault",
      headers: { cookie: cookieA },
      payload: { formatVersion: 1, keyGeneration: 1, header: header.toString("base64") },
    });
    const envelope = randomBytes(300);
    const push = await app.inject({
      method: "POST",
      url: "/v1/sync",
      headers: { cookie: cookieA },
      payload: {
        operationId: randomUUID(),
        records: [
          {
            id: randomUUID(),
            revision: 1,
            envelope: envelope.toString("base64"),
            contentHash: randomBytes(32).toString("base64"),
          },
        ],
      },
    });
    assert.equal(push.statusCode, 200, push.body);

    // Device two: a browser that stored nothing, re-deriving the same key.
    const { res: signedIn } = await login(label, client);
    assert.equal(signedIn.statusCode, 200, signedIn.body);
    const cookieB = cookieOf(signedIn);
    assert.notEqual(cookieB, cookieA, "a sign-in must issue a fresh session");

    const vault = json(await app.inject({ method: "GET", url: "/v1/vault", headers: { cookie: cookieB } }));
    assert.equal(Buffer.from(vault.header, "base64").toString("hex"), header.toString("hex"));

    const delta = json(await app.inject({ method: "GET", url: "/v1/sync?since=0", headers: { cookie: cookieB } }));
    assert.equal(delta.records.length, 1);
    assert.equal(Buffer.from(delta.records[0].envelope, "base64").toString("hex"), envelope.toString("hex"));
  });

  it("refuses a different passphrase", async () => {
    const label = uniq();
    assert.equal((await register(label)).res.statusCode, 200);
    const { res } = await login(label, new Client()); // a key derived from something else
    assert.equal(res.statusCode, 401);
    assert.equal(json(res).message, "authentication failed");
  });

  it("refuses an unknown account with the same answer as a wrong passphrase", async () => {
    const known = uniq();
    const { client } = await register(known);
    const { res: wrongPass } = await login(known, new Client());
    const { res: unknown } = await login(uniq(), client);
    assert.equal(unknown.statusCode, wrongPass.statusCode);
    assert.equal(json(unknown).message, json(wrongPass).message);
  });

  it("hands an unknown label a salt it cannot distinguish from a real one", async () => {
    const real = uniq();
    await register(real);
    const ghost = uniq();

    const a = json(await options(ghost, "key_login"));
    const b = json(await options(ghost, "key_login"));
    assert.equal(a.salt, b.salt, "a decoy salt that changes announces that it is a decoy");

    const r = json(await options(real, "key_login"));
    assert.deepEqual(Object.keys(a).sort(), Object.keys(r).sort());
    assert.equal(Buffer.from(a.salt, "base64").length, Buffer.from(r.salt, "base64").length);
    assert.deepEqual(a.kdf, r.kdf);

    // And the decoy is specific to the label, not one value for everything.
    const other = json(await options(uniq(), "key_login"));
    assert.notEqual(other.salt, a.salt);
  });

  it("refuses a replayed challenge", async () => {
    const label = uniq();
    const { client } = await register(label);
    const o = json(await options(label, "key_login"));
    const payload = {
      challengeId: o.challengeId,
      label,
      signature: client.sign("key_login", label, o.challenge),
    };
    assert.equal((await app.inject({ method: "POST", url: "/v1/auth/key/verify", payload })).statusCode, 200);
    const second = await app.inject({ method: "POST", url: "/v1/auth/key/verify", payload });
    assert.equal(second.statusCode, 400, "the same challenge was accepted twice");
  });

  it("refuses a registration signature replayed as a sign-in", async () => {
    const label = uniq();
    const { client, opts } = await register(label);
    // Same key, same label, a signature made for the other ceremony.
    const o = json(await options(label, "key_login"));
    const res = await app.inject({
      method: "POST",
      url: "/v1/auth/key/verify",
      payload: { challengeId: o.challengeId, label, signature: client.sign("key_register", label, o.challenge) },
    });
    assert.equal(res.statusCode, 401);
    assert.ok(opts.challenge);
  });

  it("refuses a signature made for a different account", async () => {
    const mine = uniq();
    const theirs = uniq();
    const { client } = await register(mine);
    await register(theirs);
    const o = json(await options(theirs, "key_login"));
    const res = await app.inject({
      method: "POST",
      url: "/v1/auth/key/verify",
      // Signed over my own label, presented against theirs.
      payload: { challengeId: o.challengeId, label: theirs, signature: client.sign("key_login", mine, o.challenge) },
    });
    assert.equal(res.statusCode, 401);
  });

  it("refuses a second account on the same name", async () => {
    const label = uniq();
    assert.equal((await register(label)).res.statusCode, 200);
    const { res } = await register(label);
    assert.equal(res.statusCode, 409);
  });

  it("treats one name written two ways as one account", async () => {
    const label = uniq();
    const { client } = await register(label.toUpperCase());
    const { res } = await login(label, client);
    assert.equal(res.statusCode, 200, "case folding is not applied consistently");
  });

  it("refuses a name that is too short or has characters that could impersonate another", async () => {
    for (const bad of ["ab", "a".repeat(65), "alice bob", "alice/bob", "../etc", "ALICEİ"]) {
      const res = await options(bad, "key_login");
      assert.equal(res.statusCode, 400, `accepted ${JSON.stringify(bad)}`);
    }
  });

  it("stores a public key and nothing that could stand in for a passphrase", async () => {
    const label = uniq();
    const { client } = await register(label);
    const row = await one(`SELECT * FROM account_keys WHERE label = $1`, [label]);
    assert.equal(Buffer.from(row.public_key).toString("hex"), client.publicKey.toString("hex"));
    assert.equal(Buffer.from(row.salt).length, 16);

    // No column here may hold anything private. The check is structural: every
    // column is either one of the known-public fields or plain metadata.
    const cols = (
      await query(
        `SELECT column_name, data_type FROM information_schema.columns WHERE table_name = 'account_keys'`,
      )
    ).rows.map((c) => c.column_name);
    const allowed = new Set([
      "id",
      "user_id",
      "label",
      "public_key",
      "salt",
      "kdf_mem_kib",
      "kdf_iterations",
      "kdf_parallelism",
      "created_at",
      "last_used_at",
    ]);
    for (const c of cols) assert.ok(allowed.has(c), `unreviewed column account_keys.${c}`);
    for (const c of cols) assert.ok(!/pass|secret|private|seed/i.test(c), `suspicious column ${c}`);
  });

  it("spends the same work rejecting an unknown name as a wrong passphrase", async () => {
    // Regression for F-0006. The response text was already identical; the cost
    // was not, and a timing difference is an account-existence oracle just as
    // surely as a different error message.
    const label = uniq();
    const { client } = await register(label);

    const time = async (fn) => {
      const runs = [];
      for (let i = 0; i < 6; i++) {
        const t = process.hrtime.bigint();
        await fn();
        runs.push(Number(process.hrtime.bigint() - t) / 1e6);
      }
      runs.sort((x, y) => x - y);
      return runs[Math.floor(runs.length / 2)]; // median: the DB is noisy
    };

    const wrongPass = await time(() => login(label, new Client()));
    const unknown = await time(() => login(uniq(), client));

    // Both paths must run a signature verification. A generous bound: the point
    // is that the unknown-account path is not an order of magnitude cheaper.
    const ratio = Math.max(wrongPass, unknown) / Math.max(1e-3, Math.min(wrongPass, unknown));
    assert.ok(ratio < 3, `sign-in timing differs by ${ratio.toFixed(1)}x (${wrongPass}ms vs ${unknown}ms)`);
  });

  it("builds the signed message exactly as the core does", () => {
    // The same literal appears in core/src/identity.rs. Two implementations, one
    // vector: if either drifts, one of the two tests fails.
    assert.equal(
      message("key_login", "alice", Buffer.alloc(32, 9).toString("base64")).toString("hex"),
      "736e735f7661756c742f76312f6163636f756e742d61757468000205616c696365" +
        "0909090909090909090909090909090909090909090909090909090909090909",
    );
  });
});
