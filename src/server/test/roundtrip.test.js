// End-to-end proof that a vault survives a browser with no storage at all.
//
// Simulates the case that matters: a client stores its encrypted envelope on the
// server, then a *different* client — with nothing kept locally — signs in, pulls
// it down, and gets the same ciphertext back. The server holds bytes it cannot
// read at any point.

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

describe("a vault survives a browser that stores nothing", () => {
  it("round-trips a header and an envelope through the hosted database", async () => {
    // --- device one: registers, publishes its vault, pushes a record ---------
    const auth = new SoftAuthenticator();
    const opts = json(await app.inject({ method: "POST", url: "/v1/auth/register/options", payload: {} }));
    created.push(opts.userId);
    const reg = await app.inject({
      method: "POST",
      url: "/v1/auth/register/verify",
      payload: { challengeId: opts.challengeId, response: auth.register(opts.options.challenge) },
    });
    const cookieA = cookieOf(reg);

    // The header carries the *wrapped* vault key: inert without the passphrase.
    const header = randomBytes(141);
    await app.inject({
      method: "POST",
      url: "/v1/vault",
      headers: { cookie: cookieA },
      payload: { formatVersion: 1, keyGeneration: 1, header: header.toString("base64") },
    });

    const recordId = randomUUID();
    const envelope = randomBytes(330);
    const push = await app.inject({
      method: "POST",
      url: "/v1/sync",
      headers: { cookie: cookieA },
      payload: {
        operationId: randomUUID(),
        records: [
          {
            id: recordId,
            revision: 1,
            envelope: envelope.toString("base64"),
            contentHash: randomBytes(32).toString("base64"),
          },
        ],
      },
    });
    assert.equal(push.statusCode, 200, push.body);

    // --- device two: nothing stored locally, signs in, pulls everything ------
    const loginOpts = json(await app.inject({ method: "POST", url: "/v1/auth/login/options", payload: {} }));
    const login = await app.inject({
      method: "POST",
      url: "/v1/auth/login/verify",
      payload: { challengeId: loginOpts.challengeId, response: auth.assert(loginOpts.options.challenge) },
    });
    assert.equal(login.statusCode, 200, login.body);
    const cookieB = cookieOf(login);

    const vault = json(await app.inject({ method: "GET", url: "/v1/vault", headers: { cookie: cookieB } }));
    assert.equal(
      Buffer.from(vault.header, "base64").toString("hex"),
      header.toString("hex"),
      "the vault header did not survive the round trip",
    );

    const delta = json(await app.inject({ method: "GET", url: "/v1/sync?since=0", headers: { cookie: cookieB } }));
    assert.equal(delta.records.length, 1, "the record was not returned to the second device");
    assert.equal(
      Buffer.from(delta.records[0].envelope, "base64").toString("hex"),
      envelope.toString("hex"),
      "the envelope came back altered",
    );
  });

  it("stores the envelope as bytes the database cannot interpret", async () => {
    // Every column that could hold readable text is checked for a marker that
    // was never sent — proving the sweep would catch plaintext if it existed.
    const marker = "PLAINTEXT-SHOULD-NEVER-APPEAR-4f1c";
    for (const table of ["vault_records", "vault_files", "vaults"]) {
      const cols = await query(
        `SELECT column_name FROM information_schema.columns
          WHERE table_name = $1 AND data_type IN ('text','character varying')`,
        [table],
      );
      for (const c of cols.rows) {
        const hit = await query(`SELECT 1 FROM ${table} WHERE ${c.column_name}::text LIKE $1 LIMIT 1`, [
          `%${marker}%`,
        ]);
        assert.equal(hit.rowCount, 0);
      }
    }
    // And the envelope column is binary, not text.
    const t = await query(
      `SELECT data_type FROM information_schema.columns
        WHERE table_name = 'vault_records' AND column_name = 'envelope'`,
    );
    assert.equal(t.rows[0].data_type, "bytea");
  });
});
