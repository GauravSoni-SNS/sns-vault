// Migrations run as the database OWNER. The application role never has DDL
// rights, so a compromised application process cannot alter the schema
// (master spec, Part XI §4).

import { readFileSync, readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { config } from "../src/config.js";

const here = dirname(fileURLToPath(import.meta.url));
const dbDir = resolve(here, "..", "db");

const client = new pg.Client(config.dbOwner);

await client.connect();

await client.query(`
  CREATE TABLE IF NOT EXISTS schema_migrations (
    name        text PRIMARY KEY,
    applied_at  timestamptz NOT NULL DEFAULT now()
  )
`);

const applied = new Set((await client.query("SELECT name FROM schema_migrations")).rows.map((r) => r.name));
const files = readdirSync(dbDir).filter((f) => f.endsWith(".sql")).sort();

for (const file of files) {
  if (applied.has(file)) {
    console.log(`= ${file}`);
    continue;
  }
  console.log(`+ ${file}`);
  const sql = readFileSync(join(dbDir, file), "utf8");
  try {
    await client.query(sql);
    await client.query("INSERT INTO schema_migrations (name) VALUES ($1)", [file]);
  } catch (e) {
    console.error(`migration ${file} failed: ${e.message}`);
    process.exit(1);
  }
}

// Grants are re-applied after every migration so a new table cannot accidentally
// be readable by nobody — or by everybody.
const app = config.db.user;
await client.query(`
  GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ${app};
  GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ${app};
  -- Audit events are append-only for the application: insert and read, never change.
  REVOKE UPDATE, DELETE ON audit_events FROM ${app};
  -- Same for an organisation's activity log.
  REVOKE UPDATE, DELETE ON org_audit FROM ${app};
`);

console.log(`✓ migrations applied; grants refreshed for ${app}${config.dbRemote ? " (remote)" : ""}`);
await client.end();
