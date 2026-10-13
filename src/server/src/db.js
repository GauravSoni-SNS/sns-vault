// Database access. Every statement is parameterized — string-concatenated SQL is
// a build-breaking defect (master spec, Part XI §4).
//
// Row-level security (db/007). An authenticated request runs as ONE database
// transaction on one connection, and the first statement of that transaction
// sets `app.user_id` to the caller's account with transaction-local scope
// (`set_config(..., true)`). Postgres then refuses every vault row that is not
// the caller's, whatever the SQL says.
//
// Why a transaction and not a connection-wide setting: behind a transaction-mode
// pooler (Neon's "-pooler" endpoint, PgBouncer), consecutive statements can run
// on different server connections. A connection-wide setting could then be
// missing — or, worse, left over from someone else's request. A transaction is
// always kept on one server connection, and its local setting ends with it.
//
// The transaction is committed before the response is sent (app.js, onSend), so
// a client never sees "saved" for something that was not. Route-level `tx()`
// calls inside it become savepoints. Unauthenticated work (sign-in, challenges,
// rate limits) uses the pool with no setting — and so sees no vault data at all.

import { AsyncLocalStorage } from "node:async_hooks";
import pg from "pg";
import { config } from "./config.js";

export const pool = new pg.Pool(config.db);

// The database host closes connections it considers idle (Neon suspends idle
// compute and its pooler drops sessions). pg reports that as an 'error' event;
// with no listener, Node treats it as fatal and the whole API exits (found
// 2026-10-13: the server died ~17 minutes after starting). A lost connection is
// not an emergency: the pool discards idle ones itself, and one held by a request
// fails its next query, which releases it with the error so it is destroyed.
pool.on("error", () => {
  /* an idle connection was closed by the server; the pool has already dropped it */
});

/** Keep a checked-out connection's 'error' event from taking the process down. */
function guarded(client) {
  if (!client.__snsGuarded) {
    client.on("error", () => {
      /* the next query on this client fails and it is released as broken */
    });
    client.__snsGuarded = true;
  }
  return client;
}

const context = new AsyncLocalStorage();

/** Run `fn` with a fresh per-request database context. Returns the context. */
export function enterRequestContext(fn) {
  const store = { userId: null, client: null, done: false, savepoints: 0 };
  context.run(store, fn);
  return store;
}

/**
 * Name the account this request acts for. Every later query in the request
 * runs as that account. Set once: a request never changes who it is.
 */
export function setRequestUser(userId) {
  const store = context.getStore();
  if (!store) return;
  if (store.userId && store.userId !== userId) throw new Error("request user already set");
  store.userId = userId;
}

/** Commit the request's transaction. Called before the response is sent. */
export async function commitRequestContext(store) {
  if (!store?.client || store.done) return;
  store.done = true;
  const client = await store.client;
  // COMMIT of a failed transaction rolls it back and reports success; that is
  // what we want — a request that failed part-way changes nothing.
  await client.query("COMMIT");
}

/** Give the request's connection back. Rolls back anything not committed. Safe to call twice. */
export async function releaseRequestContext(store) {
  if (!store?.client) return;
  const pending = store.client;
  store.client = null;
  let client;
  try {
    client = await pending;
  } catch {
    return; // never connected
  }
  try {
    if (!store.done) await client.query("ROLLBACK");
    client.release();
  } catch (e) {
    // A connection in an unknown state must never serve anyone else.
    client.release(e instanceof Error ? e : new Error(String(e)));
  }
}

async function executor() {
  const store = context.getStore();
  if (!store?.userId) return pool;
  if (store.done) throw new Error("query after the request's transaction was committed");
  store.client ??= (async () => {
    const client = guarded(await pool.connect());
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.user_id', $1, true)", [store.userId]);
    } catch (e) {
      client.release(e instanceof Error ? e : new Error(String(e)));
      throw e;
    }
    return client;
  })();
  return store.client;
}

export async function query(text, params) {
  return (await executor()).query(text, params);
}

export async function one(text, params) {
  const r = await (await executor()).query(text, params);
  return r.rows[0] ?? null;
}

export async function many(text, params) {
  const r = await (await executor()).query(text, params);
  return r.rows;
}

/**
 * Run a function atomically, rolling back on any throw. Inside an
 * authenticated request this is a savepoint within the request's transaction;
 * otherwise it is a transaction of its own.
 */
export async function tx(fn) {
  const store = context.getStore();
  if (store?.userId) {
    const client = await executor();
    const sp = `sp_${++store.savepoints}`;
    await client.query(`SAVEPOINT ${sp}`);
    try {
      const out = await fn(client);
      await client.query(`RELEASE SAVEPOINT ${sp}`);
      return out;
    } catch (e) {
      await client.query(`ROLLBACK TO SAVEPOINT ${sp}`);
      await client.query(`RELEASE SAVEPOINT ${sp}`);
      throw e;
    }
  }
  const client = guarded(await pool.connect());
  try {
    await client.query("BEGIN");
    const out = await fn(client);
    await client.query("COMMIT");
    return out;
  } catch (e) {
    await client.query("ROLLBACK");
    throw e;
  } finally {
    client.release();
  }
}

/**
 * Run `fn` as `userId`, outside any HTTP request — for tests and operator
 * scripts that must see what that account sees, and nothing more.
 */
export async function asUser(userId, fn) {
  let store;
  let result;
  let failure;
  await new Promise((resolve) => {
    store = enterRequestContext(() => {
      setRequestUser(userId);
      Promise.resolve()
        .then(fn)
        .then(
          (r) => (result = r),
          (e) => (failure = e),
        )
        .finally(resolve);
    });
  });
  try {
    if (failure === undefined) await commitRequestContext(store);
  } finally {
    await releaseRequestContext(store);
  }
  if (failure !== undefined) throw failure;
  return result;
}

/**
 * Advance a vault's change counter and return the new value.
 *
 * The counter is what "give me everything since N" is built on, and it only ever
 * increases — enforced by a database trigger, so neither an application bug nor a
 * compromised application process can wind it backwards.
 */
export async function bumpCursor(client, vaultId) {
  const r = await client.query(
    `UPDATE vault_cursor SET counter = counter + 1 WHERE vault_id = $1 RETURNING counter`,
    [vaultId],
  );
  if (r.rowCount === 0) throw new Error("vault cursor missing");
  return Number(r.rows[0].counter);
}

export async function close() {
  await pool.end();
}
