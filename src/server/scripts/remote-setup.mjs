// Prepare a hosted PostgreSQL (Neon, RDS, Supabase, …) for the API.
//
//   node scripts/remote-setup.mjs
//
// Reads DATABASE_URL — the owner account the provider gave you — and creates a
// separate least-privilege role for the API to use. The API is never given the
// owner credentials, so a compromised API process cannot run DDL, drop tables, or
// rewrite the audit log (master spec, Part XI §4).
//
// The generated application password is written to .env.local, which is
// gitignored. Re-running is safe: the role is created if missing and its password
// is reset to the one in .env.local.

import { randomBytes } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { config, loadEnv } from "../src/config.js";

const here = dirname(fileURLToPath(import.meta.url));
const serverDir = resolve(here, "..");
const envFile = join(serverDir, ".env.local");
const env = loadEnv();

if (!env.DATABASE_URL) {
  console.error("DATABASE_URL is not set. Put it in src/server/.env.local first.");
  process.exit(1);
}

const APP_USER = env.PG_APP_USER ?? "sns_app";
const appPassword = env.PG_APP_PASSWORD || randomBytes(24).toString("base64url");

const client = new pg.Client(config.dbOwner);
await client.connect();

const who = await client.query("select current_user, current_database()");
console.log(`connected as ${who.rows[0].current_user} to ${who.rows[0].current_database}`);

const exists = await client.query("select 1 from pg_roles where rolname = $1", [APP_USER]);
if (exists.rowCount === 0) {
  console.log(`› creating role ${APP_USER}`);
  await client.query(`CREATE ROLE ${APP_USER} LOGIN PASSWORD ${quote(appPassword)}`);
} else {
  console.log(`› role ${APP_USER} exists; resetting its password`);
  await client.query(`ALTER ROLE ${APP_USER} WITH LOGIN PASSWORD ${quote(appPassword)}`);
}

// No DDL, no ownership, nothing it is not given explicitly by the migration.
console.log("› restricting privileges");
await client.query(`REVOKE ALL ON SCHEMA public FROM PUBLIC`);
await client.query(`GRANT USAGE ON SCHEMA public TO ${APP_USER}`);
await client.query(`REVOKE CREATE ON SCHEMA public FROM ${APP_USER}`);

// On managed providers the owner is often a member of the new role, which would
// let the API inherit owner rights. Break that inheritance if it exists.
await client.query(`ALTER ROLE ${APP_USER} NOINHERIT`).catch(() => {});

await client.end();

// Persist the application password next to DATABASE_URL.
const lines = existsSync(envFile) ? readFileSync(envFile, "utf8").split("\n") : [];
const without = lines.filter((l) => !/^PG_APP_(USER|PASSWORD)=/.test(l.trim()));
writeFileSync(
  envFile,
  [...without.filter((l) => l.trim() !== ""), `PG_APP_USER=${APP_USER}`, `PG_APP_PASSWORD=${appPassword}`, ""].join("\n"),
  "utf8",
);

console.log(`✓ ${APP_USER} ready; credentials written to .env.local`);
console.log("  next: npm run migrate");

/** Quote a literal for SQL. Passwords cannot be parameterised in CREATE ROLE. */
function quote(value) {
  return `'${value.replace(/'/g, "''")}'`;
}
