// The database host closing a connection must not take the API down
// (found 2026-10-13: an idle connection dropped by Neon crashed the server).

import assert from "node:assert/strict";
import { after, describe, it } from "node:test";
import { close, pool } from "../src/db.js";
import { asOwner } from "./owner.js";

after(async () => {
  await close();
});

describe("database connections", () => {
  it("survives the server closing an idle connection", async (t) => {
    // Put one connection in the pool's idle list and learn which backend it is.
    const { rows } = await pool.query("SELECT pg_backend_pid() AS pid");
    const pid = rows[0].pid;

    // Close it from the database side, as an idle timeout would.
    let killed = false;
    try {
      killed = await asOwner(async (c) => (await c.query("SELECT pg_terminate_backend($1) AS ok", [pid])).rows[0].ok);
    } catch (e) {
      t.skip(`cannot terminate a backend on this database: ${e.message}`);
      return;
    }
    if (!killed) {
      t.skip("the database did not terminate the backend");
      return;
    }
    await new Promise((r) => setTimeout(r, 500));

    // Still here (no unhandled 'error'), and the next query gets a fresh connection.
    const again = await pool.query("SELECT 1 AS ok");
    assert.equal(again.rows[0].ok, 1);
  });
});
