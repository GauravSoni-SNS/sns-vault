// A connection as the database OWNER, for tests that check what the database
// itself enforces (triggers, constraints) regardless of row-level security.
// The API never connects this way; only migrations and these tests do.

import pg from "pg";
import { config } from "../src/config.js";

export async function asOwner(fn) {
  const client = new pg.Client(config.dbOwner);
  await client.connect();
  try {
    return await fn(client);
  } finally {
    await client.end();
  }
}
