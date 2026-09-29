// Database access. Every statement is parameterized — string-concatenated SQL is
// a build-breaking defect (master spec, Part XI §4).

import pg from "pg";
import { config } from "./config.js";

export const pool = new pg.Pool(config.db);

export function query(text, params) {
  return pool.query(text, params);
}

export async function one(text, params) {
  const r = await pool.query(text, params);
  return r.rows[0] ?? null;
}

export async function many(text, params) {
  const r = await pool.query(text, params);
  return r.rows;
}

/** Run a function inside a transaction, rolling back on any throw. */
export async function tx(fn) {
  const client = await pool.connect();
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
