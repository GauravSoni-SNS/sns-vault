// Row-level security (db/007): the database, not just the API, keeps each
// account's vault rows to that account.
//
// These go around the API on purpose. They run SQL directly as the application
// role — the position a bug that drops a WHERE clause, or an injected statement,
// would be in — and check that Postgres itself refuses.

import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { after, before, describe, it } from "node:test";
import { buildApp } from "../src/app.js";
import { asUser, close, query } from "../src/db.js";
import { SoftAuthenticator } from "./authenticator.js";

let app;
const createdUsers = [];

before(async () => {
  await query(`DELETE FROM rate_limits`);
  app = await buildApp();
  await app.ready();
});

after(async () => {
  for (const id of createdUsers) await query(`DELETE FROM users WHERE id = $1`, [id]);
  await app.close();
  await close();
});

const json = (res) => JSON.parse(res.body);
const cookieOf = (res) => {
  const raw = res.headers["set-cookie"];
  return (Array.isArray(raw) ? raw[0] : raw)?.split(";")[0] ?? null;
};

/** A real account with a real vault and one record, made through the API. */
async function accountWithVault() {
  const auth = new SoftAuthenticator();
  const o = await app.inject({ method: "POST", url: "/v1/auth/register/options", payload: {} });
  const { userId, challengeId, options } = json(o);
  createdUsers.push(userId);
  const v = await app.inject({
    method: "POST",
    url: "/v1/auth/register/verify",
    payload: { challengeId, response: auth.register(options.challenge) },
  });
  assert.equal(v.statusCode, 200, v.body);
  const cookie = cookieOf(v);
  const vault = await app.inject({
    method: "POST",
    url: "/v1/vault",
    headers: { cookie },
    payload: { formatVersion: 1, keyGeneration: 1, header: randomBytes(141).toString("base64") },
  });
  assert.equal(vault.statusCode, 200, vault.body);
  const push = await app.inject({
    method: "POST",
    url: "/v1/sync",
    headers: { cookie },
    payload: {
      operationId: randomUUID(),
      records: [{ id: randomUUID(), revision: 1, envelope: randomBytes(64).toString("base64"), contentHash: randomBytes(32).toString("base64") }],
    },
  });
  assert.equal(push.statusCode, 200, push.body);
  return { userId, vaultId: json(vault).vaultId, cookie };
}

describe("row-level security", () => {
  it("shows the application role no vault data at all without an account", async () => {
    await accountWithVault();
    for (const table of ["vaults", "vault_records", "vault_cursor", "devices"]) {
      const r = await query(`SELECT count(*)::int AS n FROM ${table}`);
      assert.equal(r.rows[0].n, 0, `${table} is readable with no account set`);
    }
  });

  it("lets an account see only its own rows, even with a query that asks for everything", async () => {
    const a = await accountWithVault();
    const b = await accountWithVault();
    await asUser(a.userId, async () => {
      const vaults = await query(`SELECT id FROM vaults`);
      assert.deepEqual(
        vaults.rows.map((r) => r.id),
        [a.vaultId],
        "a query with no WHERE clause returned another account's vault",
      );
      const theirs = await query(`SELECT count(*)::int AS n FROM vault_records WHERE vault_id = $1`, [b.vaultId]);
      assert.equal(theirs.rows[0].n, 0, "another account's records were readable by id");
    });
  });

  it("refuses to change or create rows in another account's vault", async () => {
    const a = await accountWithVault();
    const b = await accountWithVault();
    await asUser(a.userId, async () => {
      const upd = await query(`UPDATE vaults SET header = $1 WHERE id = $2`, [Buffer.from("x"), b.vaultId]);
      assert.equal(upd.rowCount, 0, "another account's vault header was overwritten");
      const del = await query(`DELETE FROM vault_records WHERE vault_id = $1`, [b.vaultId]);
      assert.equal(del.rowCount, 0, "another account's records were deleted");
    });
    await assert.rejects(
      () =>
        asUser(a.userId, () =>
          query(
            `INSERT INTO vault_records (id, vault_id, revision, envelope, content_hash) VALUES ($1, $2, 1, $3, $4)`,
            [randomUUID(), b.vaultId, Buffer.from("planted"), randomBytes(32)],
          ),
        ),
      /row-level security/,
      "a record was planted in another account's vault",
    );
  });

  it("still serves the owner through the API", async () => {
    const a = await accountWithVault();
    const res = await app.inject({ method: "GET", url: "/v1/sync?since=0", headers: { cookie: a.cookie } });
    assert.equal(res.statusCode, 200, res.body);
    assert.equal(json(res).records.length, 1);
  });
});
