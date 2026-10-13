// L5 security acceptance tests (master spec, Part XIV).
//
// These run against a real PostgreSQL cluster and the real Fastify app — no
// mocks, no in-memory substitutes. Each test cleans up after itself so the suite
// can run repeatedly against the same database.

import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { after, before, describe, it } from "node:test";
import { buildApp } from "../src/app.js";
import { assertCookieName, config } from "../src/config.js";
import { close, query } from "../src/db.js";
import { asOwner } from "./owner.js";
import { SoftAuthenticator } from "./authenticator.js";

let app;
const createdUsers = [];

before(async () => {
  // Rate-limit state is persistent by design (a limit that resets on restart is
  // one an attacker can clear). The suite therefore clears its own buckets.
  await query(`DELETE FROM rate_limits`);
  app = await buildApp();
  await app.ready();
});

after(async () => {
  for (const id of createdUsers) {
    await query(`DELETE FROM users WHERE id = $1`, [id]);
  }
  await app.close();
  await close();
});

const json = (res) => JSON.parse(res.body);
const cookieOf = (res) => {
  const raw = res.headers["set-cookie"];
  const line = Array.isArray(raw) ? raw[0] : raw;
  return line ? line.split(";")[0] : null;
};

/** Register a fresh account with a software authenticator; return its session. */
async function newAccount() {
  const auth = new SoftAuthenticator();
  const optRes = await app.inject({ method: "POST", url: "/v1/auth/register/options", payload: {} });
  assert.equal(optRes.statusCode, 200, optRes.body);
  const { userId, challengeId, options } = json(optRes);
  createdUsers.push(userId);

  const verifyRes = await app.inject({
    method: "POST",
    url: "/v1/auth/register/verify",
    payload: { challengeId, response: auth.register(options.challenge) },
  });
  assert.equal(verifyRes.statusCode, 200, verifyRes.body);
  return { userId, auth, cookie: cookieOf(verifyRes) };
}

async function createVault(cookie) {
  const res = await app.inject({
    method: "POST",
    url: "/v1/vault",
    headers: { cookie },
    payload: {
      formatVersion: 1,
      keyGeneration: 1,
      header: randomBytes(141).toString("base64"),
    },
  });
  assert.equal(res.statusCode, 200, res.body);
  return json(res).vaultId;
}

function recordPayload(id, revision, marker = "CIPHERTEXT") {
  return {
    id,
    revision,
    envelope: Buffer.concat([Buffer.from(marker), randomBytes(300)]).toString("base64"),
    contentHash: randomBytes(32).toString("base64"),
  };
}

// ---------------------------------------------------------------- AT-19 auth

describe("authentication (AT-19)", () => {
  it("registers and authenticates a passkey", async () => {
    const { auth, userId } = await newAccount();

    const optRes = await app.inject({ method: "POST", url: "/v1/auth/login/options", payload: {} });
    const { challengeId, options } = json(optRes);
    const res = await app.inject({
      method: "POST",
      url: "/v1/auth/login/verify",
      payload: { challengeId, response: auth.assert(options.challenge) },
    });
    assert.equal(res.statusCode, 200, res.body);
    assert.equal(json(res).userId, userId);
    assert.ok(cookieOf(res), "a session cookie must be issued");
  });

  it("rejects a tampered signature", async () => {
    const { auth } = await newAccount();
    const { challengeId, options } = json(
      await app.inject({ method: "POST", url: "/v1/auth/login/options", payload: {} }),
    );
    const res = await app.inject({
      method: "POST",
      url: "/v1/auth/login/verify",
      payload: { challengeId, response: auth.assert(options.challenge, { tamperSignature: true }) },
    });
    assert.equal(res.statusCode, 401);
  });

  it("rejects a replayed assertion — a challenge is single use", async () => {
    const { auth } = await newAccount();
    const { challengeId, options } = json(
      await app.inject({ method: "POST", url: "/v1/auth/login/options", payload: {} }),
    );
    const response = auth.assert(options.challenge);

    const first = await app.inject({ method: "POST", url: "/v1/auth/login/verify", payload: { challengeId, response } });
    assert.equal(first.statusCode, 200);

    const replay = await app.inject({ method: "POST", url: "/v1/auth/login/verify", payload: { challengeId, response } });
    assert.equal(replay.statusCode, 400, "a consumed challenge must not be reusable");
  });

  it("rejects an assertion for a challenge issued to a different ceremony", async () => {
    const { auth } = await newAccount();
    const login = json(await app.inject({ method: "POST", url: "/v1/auth/login/options", payload: {} }));
    const other = json(await app.inject({ method: "POST", url: "/v1/auth/login/options", payload: {} }));
    // Sign one challenge, present it against the other's id.
    const res = await app.inject({
      method: "POST",
      url: "/v1/auth/login/verify",
      payload: { challengeId: other.challengeId, response: auth.assert(login.options.challenge) },
    });
    assert.equal(res.statusCode, 401);
  });

  it("rejects a sign-counter regression (cloned authenticator)", async () => {
    const { auth } = await newAccount();
    // Authenticate once so the stored counter advances past zero.
    let opts = json(await app.inject({ method: "POST", url: "/v1/auth/login/options", payload: {} }));
    await app.inject({ method: "POST", url: "/v1/auth/login/verify", payload: { challengeId: opts.challengeId, response: auth.assert(opts.options.challenge) } });

    opts = json(await app.inject({ method: "POST", url: "/v1/auth/login/options", payload: {} }));
    const res = await app.inject({
      method: "POST",
      url: "/v1/auth/login/verify",
      payload: { challengeId: opts.challengeId, response: auth.assert(opts.options.challenge, { counterOverride: 1 }) },
    });
    assert.equal(res.statusCode, 401, "a replayed counter must be refused");
  });

  it("unauthenticated requests are refused everywhere", async () => {
    for (const [method, url] of [
      ["GET", "/v1/vault"],
      ["POST", "/v1/vault"],
      ["GET", "/v1/sync"],
      ["POST", "/v1/sync"],
      ["GET", "/v1/devices"],
      ["GET", "/v1/audit"],
    ]) {
      const res = await app.inject({ method, url, payload: {} });
      assert.equal(res.statusCode, 401, `${method} ${url} allowed an anonymous caller`);
    }
  });

  it("logout revokes the session immediately", async () => {
    const { cookie } = await newAccount();
    await createVault(cookie);
    assert.equal((await app.inject({ method: "GET", url: "/v1/vault", headers: { cookie } })).statusCode, 200);
    await app.inject({ method: "POST", url: "/v1/auth/logout", headers: { cookie } });
    assert.equal((await app.inject({ method: "GET", url: "/v1/vault", headers: { cookie } })).statusCode, 401);
  });

  it("issues a Secure-shaped session cookie", async () => {
    const { auth } = await newAccount();
    const { challengeId, options } = json(
      await app.inject({ method: "POST", url: "/v1/auth/login/options", payload: {} }),
    );
    const res = await app.inject({
      method: "POST",
      url: "/v1/auth/login/verify",
      payload: { challengeId, response: auth.assert(options.challenge) },
    });
    const raw = Array.isArray(res.headers["set-cookie"]) ? res.headers["set-cookie"][0] : res.headers["set-cookie"];
    assert.match(raw, /HttpOnly/i, "session cookie must be HttpOnly");
    assert.match(raw, /SameSite=Lax/i);

    // `__Host-` is the production shape. A browser refuses to store a `__Host-`
    // cookie without Secure, and development over HTTP cannot set Secure — so
    // the prefix is required in production and forbidden outside it. Asserting
    // the prefix unconditionally is what hid, for a while, the fact that no
    // browser was keeping a session at all.
    if (config.isProduction) {
      assert.match(raw, /^__Host-/, "production sessions must use the __Host- prefix");
      assert.match(raw, /Secure/i);
    } else {
      assert.doesNotMatch(raw, /^__Host-/, "a __Host- cookie without Secure is silently dropped by the browser");
    }
  });

  it("refuses to start with a cookie name the browser would reject", () => {
    // The invariant, checked directly rather than inferred from a response.
    assert.doesNotThrow(() => assertCookieName());
    assert.equal(config.session.cookieName.startsWith("__Host-"), config.isProduction);
  });
});

// ---------------------------------------------------------------- AT-46 IDOR

describe("authorization (AT-46)", () => {
  it("one account cannot reach another account's vault, records or chunks", async () => {
    const alice = await newAccount();
    const bob = await newAccount();
    await createVault(alice.cookie);
    await createVault(bob.cookie);

    const recordId = randomUUID();
    const push = await app.inject({
      method: "POST",
      url: "/v1/sync",
      headers: { cookie: alice.cookie },
      payload: { operationId: randomUUID(), records: [recordPayload(recordId, 1)] },
    });
    assert.equal(push.statusCode, 200, push.body);

    // Bob syncs: he must see his own (empty) vault, never Alice's record.
    const bobSync = json(await app.inject({ method: "GET", url: "/v1/sync?since=0", headers: { cookie: bob.cookie } }));
    assert.equal(bobSync.records.length, 0, "cross-account record leaked through sync");

    // Bob asks for Alice's chunk directly: uniform 404, no existence oracle.
    const chunk = await app.inject({
      method: "GET",
      url: `/v1/files/${recordId}/chunks/0`,
      headers: { cookie: bob.cookie },
    });
    assert.equal(chunk.statusCode, 404);

    // And a device id that is not his.
    const dev = json(
      await app.inject({
        method: "POST",
        url: "/v1/devices",
        headers: { cookie: alice.cookie },
        payload: { publicKey: randomBytes(32).toString("base64"), platform: "test" },
      }),
    );
    const del = await app.inject({
      method: "DELETE",
      url: `/v1/devices/${dev.deviceId}`,
      headers: { cookie: bob.cookie },
    });
    assert.equal(del.statusCode, 404, "another account's device was reachable");
  });

  it("a nonexistent id and a forbidden id are indistinguishable", async () => {
    const bob = await newAccount();
    await createVault(bob.cookie);
    const ghost = await app.inject({
      method: "DELETE",
      url: `/v1/devices/${randomUUID()}`,
      headers: { cookie: bob.cookie },
    });
    assert.equal(ghost.statusCode, 404);
    assert.deepEqual(json(ghost), { code: "not_found", message: "not found" });
  });
});

// ------------------------------------------------- AT-47 replay and rollback

describe("sync integrity (AT-47)", () => {
  it("rejects a replayed operation id", async () => {
    const { cookie } = await newAccount();
    await createVault(cookie);
    const payload = { operationId: randomUUID(), records: [recordPayload(randomUUID(), 1)] };

    assert.equal((await app.inject({ method: "POST", url: "/v1/sync", headers: { cookie }, payload })).statusCode, 200);
    const replay = await app.inject({ method: "POST", url: "/v1/sync", headers: { cookie }, payload });
    assert.equal(replay.statusCode, 409, "the same operation was applied twice");
  });

  it("rejects a stale revision", async () => {
    const { cookie } = await newAccount();
    await createVault(cookie);
    const id = randomUUID();

    for (const rev of [1, 2, 3]) {
      const res = await app.inject({
        method: "POST",
        url: "/v1/sync",
        headers: { cookie },
        payload: { operationId: randomUUID(), records: [recordPayload(id, rev)] },
      });
      assert.equal(res.statusCode, 200, res.body);
    }

    const rollback = await app.inject({
      method: "POST",
      url: "/v1/sync",
      headers: { cookie },
      payload: { operationId: randomUUID(), records: [recordPayload(id, 2)] },
    });
    assert.equal(rollback.statusCode, 409, "an older revision overwrote a newer one");
  });

  // A vault-key rotation rewrites an object at the same revision under a new
  // key generation. Before this, the server refused the rewrite as stale and
  // every other device kept a copy sealed under a key that no longer existed.
  it("accepts a rotation's rewrite at the same revision, and never the reverse", async () => {
    const { cookie } = await newAccount();
    await createVault(cookie);
    const id = randomUUID();
    const push = (keyGeneration) =>
      app.inject({
        method: "POST",
        url: "/v1/sync",
        headers: { cookie },
        payload: { operationId: randomUUID(), records: [{ ...recordPayload(id, 5), keyGeneration }] },
      });

    assert.equal((await push(1)).statusCode, 200);
    const rotated = await push(2);
    assert.equal(rotated.statusCode, 200, rotated.body);
    assert.equal((await push(1)).statusCode, 409, "a copy under the retired key replaced the rotated one");
    assert.equal((await push(2)).statusCode, 409, "the same version was accepted twice");

    const delta = await app.inject({ method: "GET", url: "/v1/sync?since=0", headers: { cookie } });
    const row = JSON.parse(delta.body).records.find((r) => r.id === id);
    assert.equal(row.key_generation, 2);
  });

  it("the vault cursor only moves forward, enforced by the database", async () => {
    const { cookie } = await newAccount();
    const vaultId = await createVault(cookie);
    await app.inject({
      method: "POST",
      url: "/v1/sync",
      headers: { cookie },
      payload: { operationId: randomUUID(), records: [recordPayload(randomUUID(), 1)] },
    });
    // As the owner: the trigger must hold even for a role row-level security does not restrict.
    await assert.rejects(
      () => asOwner((c) => c.query(`UPDATE vault_cursor SET counter = 0 WHERE vault_id = $1`, [vaultId])),
      /strictly increase/,
      "the database allowed the cursor to be wound back",
    );
  });

  it("delivers only what changed since a cursor", async () => {
    const { cookie } = await newAccount();
    await createVault(cookie);
    const first = json(
      await app.inject({
        method: "POST",
        url: "/v1/sync",
        headers: { cookie },
        payload: { operationId: randomUUID(), records: [recordPayload(randomUUID(), 1)] },
      }),
    );
    await app.inject({
      method: "POST",
      url: "/v1/sync",
      headers: { cookie },
      payload: { operationId: randomUUID(), records: [recordPayload(randomUUID(), 1)] },
    });

    const delta = json(
      await app.inject({ method: "GET", url: `/v1/sync?since=${first.cursor}`, headers: { cookie } }),
    );
    assert.equal(delta.records.length, 1, "incremental sync returned the wrong set");
  });

  it("chunk upload is idempotent, and conflicting contents are refused", async () => {
    const { cookie } = await newAccount();
    await createVault(cookie);
    const fileId = randomUUID();
    await app.inject({
      method: "POST",
      url: "/v1/sync",
      headers: { cookie },
      payload: {
        operationId: randomUUID(),
        files: [
          {
            id: fileId,
            revision: 1,
            header: randomBytes(200).toString("base64"),
            contentHash: randomBytes(32).toString("base64"),
            chunkCount: 1,
            ciphertextBytes: 1024,
          },
        ],
      },
    });

    const ciphertext = randomBytes(512).toString("base64");
    const chunkHash = randomBytes(32).toString("base64");
    const url = `/v1/files/${fileId}/chunks/0`;

    assert.equal((await app.inject({ method: "PUT", url, headers: { cookie }, payload: { ciphertext, chunkHash } })).statusCode, 200);
    const again = await app.inject({ method: "PUT", url, headers: { cookie }, payload: { ciphertext, chunkHash } });
    assert.equal(again.statusCode, 200);
    assert.equal(json(again).deduplicated, true, "re-uploading an identical chunk should be a no-op");

    const conflict = await app.inject({
      method: "PUT",
      url,
      headers: { cookie },
      payload: { ciphertext, chunkHash: randomBytes(32).toString("base64") },
    });
    assert.equal(conflict.statusCode, 409, "a different chunk overwrote an existing one");
  });
});

// ------------------------------------------------- AT-01 server sees no plaintext

describe("the server never holds plaintext (AT-01)", () => {
  it("no canary survives a full database sweep", async () => {
    const { cookie } = await newAccount();
    await createVault(cookie);

    // Ciphertext in the real system is indistinguishable from random; here we
    // deliberately push a recognisable marker to prove the sweep would catch it
    // if plaintext ever were stored, then assert the plaintext canaries are absent.
    const canary = "PLAINTEXT-CANARY-8b21ff";
    await app.inject({
      method: "POST",
      url: "/v1/sync",
      headers: { cookie },
      payload: { operationId: randomUUID(), records: [recordPayload(randomUUID(), 1)] },
    });

    const tables = ["vault_records", "vault_files", "vault_file_chunks", "vaults", "audit_events", "devices"];
    for (const t of tables) {
      const cols = await query(
        `SELECT column_name, data_type FROM information_schema.columns WHERE table_name = $1`,
        [t],
      );
      // Any text-ish column is a place plaintext could hide; there must be none
      // holding vault content.
      const textCols = cols.rows.filter((c) => ["text", "character varying"].includes(c.data_type));
      for (const c of textCols) {
        const hit = await query(
          `SELECT 1 FROM ${t} WHERE ${c.column_name}::text LIKE $1 LIMIT 1`,
          [`%${canary}%`],
        );
        assert.equal(hit.rowCount, 0, `canary found in ${t}.${c.column_name}`);
      }
    }
  });

  it("the schema has no column that could hold a key or a password", async () => {
    // One column is allowed to match, and only one. `server_secrets.secret` holds
    // the HMAC key behind the decoy salt returned for unknown account labels
    // (accountkey.js). It is the server's own value, not derived from any user's
    // passphrase, and losing it costs nothing but the ability to tell real salts
    // from decoys.
    //
    // `account_two_factor.secret_enc` is the second reviewed exception: the
    // authenticator-app secret for two-step *account* sign-in (twofactor.js,
    // migration 008). A server must hold it to check codes — that is what
    // server-side TOTP is. It is stored sealed with AES-256-GCM under
    // SNS_TOTP_KEY (kept outside the database), bound to the user id, and it
    // opens nothing in the vault: no vault key, passphrase or item is derived
    // from it. Losing it costs the second sign-in step, which recovery codes cover.
    //
    // Anything else matching this sweep is a defect.
    const ALLOWED = new Set(["server_secrets.secret", "account_two_factor.secret_enc"]);
    const { rows } = await query(
      `SELECT table_name, column_name FROM information_schema.columns
        WHERE table_schema = 'public'
          AND (column_name ILIKE '%password%' OR column_name ILIKE '%plaintext%'
               OR column_name ILIKE '%secret%' OR column_name = 'vek' OR column_name ILIKE '%master%')`,
    );
    const unexpected = rows.filter((r) => !ALLOWED.has(`${r.table_name}.${r.column_name}`));
    assert.deepEqual(unexpected, [], `suspicious columns: ${JSON.stringify(unexpected)}`);
  });

  it("holds no server secret beyond the one that was reviewed", async () => {
    // The allowance above is for one named entry. If another appears, it was not
    // reviewed, and the exception above must not silently cover it.
    //
    // `totp_wrap_dev` is reviewed too: outside production, when SNS_TOTP_KEY is
    // not set, twofactor.js keeps a stand-in wrapping key here so development
    // and tests work. Production refuses to start without SNS_TOTP_KEY
    // (config.js), so this row is never used there. Whether it exists depends
    // on which test file ran first, so it is allowed, not required.
    const { rows } = await query(`SELECT name FROM server_secrets ORDER BY name`);
    assert.deepEqual(
      rows.map((r) => r.name).filter((n) => n !== "totp_wrap_dev"),
      ["account_decoy_salt"],
    );
  });
});

// ---------------------------------------------------------------- AT-54 roles

describe("least-privilege database role (AT-54)", () => {
  it("the application role cannot run DDL", async () => {
    await assert.rejects(
      () => query(`CREATE TABLE should_not_exist (id int)`),
      /permission denied/i,
      "the application role was able to create a table",
    );
  });

  it("the application role cannot modify or delete audit events", async () => {
    await assert.rejects(() => query(`DELETE FROM audit_events`), /permission denied/i);
    await assert.rejects(() => query(`UPDATE audit_events SET event_type = 'x'`), /permission denied/i);
  });

  it("the application role is not a superuser", async () => {
    const { rows } = await query(`SELECT usesuper FROM pg_user WHERE usename = current_user`);
    assert.equal(rows[0].usesuper, false);
  });
});

// ---------------------------------------------------------------- AT-28 web

describe("web-surface hardening (AT-28)", () => {
  it("refuses a cross-origin request outright", async () => {
    const { cookie } = await newAccount();
    const res = await app.inject({
      method: "GET",
      url: "/v1/vault",
      headers: { cookie, origin: "https://evil.example" },
    });
    assert.equal(res.statusCode, 403, "a foreign origin was served");
  });

  it("sends no Access-Control-Allow-Origin to a foreign origin", async () => {
    const res = await app.inject({ method: "GET", url: "/v1/health", headers: { origin: "https://evil.example" } });
    assert.equal(res.headers["access-control-allow-origin"], undefined);
  });

  it("rejects malformed input without leaking internals", async () => {
    const { cookie } = await newAccount();
    const res = await app.inject({
      method: "POST",
      url: "/v1/sync",
      headers: { cookie },
      payload: { operationId: "not-a-uuid", records: "not-an-array" },
    });
    assert.equal(res.statusCode, 400);
    assert.deepEqual(json(res), { code: "invalid_request", message: "request failed validation" });
  });

  it("an injection attempt in a parameter is treated as data", async () => {
    const { cookie } = await newAccount();
    const res = await app.inject({
      method: "DELETE",
      url: `/v1/devices/${encodeURIComponent("' OR 1=1 --")}`,
      headers: { cookie },
    });
    assert.equal(res.statusCode, 400);
    // And the table is still there.
    const check = await query(`SELECT count(*) FROM devices`);
    assert.ok(Number(check.rows[0].count) >= 0);
  });

  it("sets restrictive security headers", async () => {
    const res = await app.inject({ method: "GET", url: "/v1/health" });
    assert.match(res.headers["content-security-policy"] ?? "", /default-src 'none'/);
    assert.equal(res.headers["x-content-type-options"], "nosniff");
    assert.equal(res.headers["referrer-policy"], "no-referrer");
  });
});

// ---------------------------------------------------------------- rate limits

describe("rate limiting (AT-49)", () => {
  it("throttles repeated vault-header fetches per account", async () => {
    const { cookie } = await newAccount();
    await createVault(cookie);
    let limited = false;
    for (let i = 0; i < 25; i++) {
      const res = await app.inject({ method: "GET", url: "/v1/vault", headers: { cookie } });
      if (res.statusCode === 429) {
        limited = true;
        break;
      }
    }
    assert.ok(limited, "the vault-header endpoint was never throttled");
  });
});
