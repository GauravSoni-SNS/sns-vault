// Configuration. Development credentials come from .env.local (gitignored);
// production takes everything from the process environment.

import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const serverDir = resolve(here, "..");

export function loadEnv() {
  const file = join(serverDir, ".env.local");
  const fromFile = existsSync(file)
    ? Object.fromEntries(
        readFileSync(file, "utf8")
          .split("\n")
          .filter((l) => l.includes("=") && !l.trimStart().startsWith("#"))
          .map((l) => {
            const i = l.indexOf("=");
            return [l.slice(0, i).trim(), l.slice(i + 1).trim()];
          }),
      )
    : {};
  // The real environment always wins, so production never reads a stray file.
  return { ...fromFile, ...process.env };
}

const env = loadEnv();

/**
 * Database connection.
 *
 * `DATABASE_URL` points at the owner account (Neon gives you one). The API never
 * uses it: it connects as a separate least-privilege role with the same host and
 * database, so a compromised API process still cannot run DDL or touch the audit
 * log (master spec, Part XI §4).
 */
function databaseConfig() {
  const url = env.DATABASE_URL;
  if (!url) {
    // Local development cluster from scripts/pg.mjs.
    return {
      owner: {
        host: env.PG_HOST ?? "127.0.0.1",
        port: Number(env.PG_PORT ?? 55432),
        database: env.PG_DATABASE ?? "sns_vault",
        user: env.PG_OWNER_USER ?? "sns_owner",
        password: env.PG_OWNER_PASSWORD ?? "",
      },
      app: {
        host: env.PG_HOST ?? "127.0.0.1",
        port: Number(env.PG_PORT ?? 55432),
        database: env.PG_DATABASE ?? "sns_vault",
        user: env.PG_APP_USER ?? "sns_app",
        password: env.PG_APP_PASSWORD ?? "",
        max: 10,
      },
      remote: false,
    };
  }

  const u = new URL(url);
  const base = {
    host: u.hostname,
    port: Number(u.port || 5432),
    database: u.pathname.replace(/^\//, ""),
    // A hosted database is reached over the internet; verify its certificate.
    ssl: { rejectUnauthorized: true },
  };
  return {
    owner: { ...base, user: decodeURIComponent(u.username), password: decodeURIComponent(u.password) },
    app: {
      ...base,
      user: env.PG_APP_USER ?? "sns_app",
      password: env.PG_APP_PASSWORD ?? "",
      // A hosted database is further away and connection-limited; keep the pool small.
      max: Number(env.PG_POOL_MAX ?? 5),
      idleTimeoutMillis: 10_000,
      connectionTimeoutMillis: 15_000,
    },
    remote: true,
  };
}

const database = databaseConfig();

const isProduction = env.NODE_ENV === "production";

export const config = {
  port: Number(env.PORT ?? 8787),
  host: env.HOST ?? "127.0.0.1",

  // The API connects as the least-privilege role, never as the owner.
  db: database.app,
  dbOwner: database.owner,
  dbRemote: database.remote,

  webauthn: {
    rpName: "SNS Vault",
    rpId: env.RP_ID ?? "localhost",
    origin: env.ORIGIN ?? "http://localhost:5173",
  },

  // Origins allowed to call the API. Exactly the app's origin in production. In
  // development, additional origins can be listed — a guardian running at
  // 127.0.0.1 is a different origin from the vault at localhost, with its own
  // storage and its own cookies, which is what makes it a separate device for
  // testing. Never a wildcard.
  allowedOrigins: (env.ALLOWED_ORIGINS ?? env.ORIGIN ?? "http://localhost:5173")
    .split(",")
    .map((o) => o.trim())
    .filter(Boolean),

  // Account identity keys (Part III §1b). These parameters are handed to the
  // client, which must reproduce them exactly, and are stored alongside every
  // key so that raising them later cannot lock anyone out of an older account.
  accountKey: {
    kdf: {
      memKib: Number(env.SNS_ACCOUNT_KDF_MEM_KIB ?? 256 * 1024),
      iterations: Number(env.SNS_ACCOUNT_KDF_ITERATIONS ?? 3),
      parallelism: Number(env.SNS_ACCOUNT_KDF_PARALLELISM ?? 4),
    },
  },

  session: {
    // Owner decision 2026-10-13: no automatic sign-out in normal use. A session
    // lasts 30 days past its last use (180 days at most); "Sign out" and "sign out
    // everywhere" stay. The session only reaches ciphertext — opening the vault
    // still needs the main password on the device — and two-step sign-in guards
    // new sign-ins.
    idleMs: 30 * 24 * 60 * 60_000,
    absoluteMs: 180 * 24 * 60 * 60_000,
    // A guardian waits; that is its job. Its session reaches only the relay.
    guardianIdleMs: 30 * 24 * 60 * 60_000,
    guardianAbsoluteMs: 90 * 24 * 60 * 60_000,
    // The `__Host-` prefix is the strongest cookie binding there is — host-only,
    // path `/`, and Secure — but a browser REJECTS a `__Host-` cookie that is
    // not Secure, and development runs over plain HTTP on localhost. Carrying
    // the prefix there does not make development safer; it makes sessions
    // silently fail to stick, which is how this was found.
    //
    // So: the prefix is used exactly when the cookie is Secure, and
    // `assertCookieName` below makes that an invariant rather than a habit.
    cookieName: isProduction ? "__Host-sns_session" : "sns_session",
  },

  limits: {
    // Per account, per window. See master spec Part III §2.
    assertionPerFiveMin: 10,
    vaultHeaderFetchPerHour: 20,
    deviceRegisterPerHour: 5,
    // Registration is throttled per source address. The test suite creates many
    // accounts from one address, so it raises this explicitly rather than the
    // limiter being weakened for everyone.
    registerPerHour: Number(env.SNS_REGISTER_LIMIT_PER_HOUR ?? 5),
    loginOptionsPerFiveMin: Number(env.SNS_LOGIN_OPTIONS_LIMIT ?? 20),
    // Account-key sign-in is guessable in a way a passkey is not, so the
    // attempt limit is per label as well as per address.
    accountKeyAttemptsPerFiveMin: Number(env.SNS_ACCOUNT_KEY_LIMIT ?? 10),
    syncPushPerMinute: 120,
    // Guardian requests per account per minute. A client-side burst lockout on
    // the guardian is the primary control; this is the backstop.
    relayRequestsPerMinute: 20,
    // Pairing codes are short enough to type, so redemption is throttled hard.
    pairingRedeemPerHour: Number(env.SNS_PAIRING_REDEEM_LIMIT ?? 20),
    maxBodyBytes: 8 * 1024 * 1024,
  },

  isProduction,

  // Organisation plans (docs/ORGANIZATIONS_PLAN.md). `seats: null` = unlimited.
  plans: {
    basic: { seats: 10, paid: false },
    standard: { seats: 50, paid: true },
    pro: { seats: null, paid: true },
  },
  // Until a payment provider is connected, paid plans can be switched on only
  // with SNS_BILLING=off (development and trials). Production refuses with
  // "payment required" — never silently gives a paid plan away.
  billing: {
    enforced: env.SNS_BILLING !== "off",
  },
  // How long an organisation invitation link stays valid.
  inviteTtlMs: 7 * 24 * 60 * 60 * 1000,

  // Two-step sign-in. The key that encrypts authenticator secrets must live
  // outside the database it protects: 64 hex characters in SNS_TOTP_KEY.
  twoFactor: {
    wrapKey: /^[0-9a-fA-F]{64}$/.test(env.SNS_TOTP_KEY ?? "") ? Buffer.from(env.SNS_TOTP_KEY, "hex") : null,
  },
};

if (config.isProduction && !config.twoFactor.wrapKey) {
  throw new Error("production needs SNS_TOTP_KEY (64 hex characters) — the key that encrypts authenticator secrets");
}

/**
 * A `__Host-` cookie that is not Secure is not stored by any browser. Failing
 * loudly at startup is the only way this cannot become a mystery later.
 */
export function assertCookieName() {
  if (config.session.cookieName.startsWith("__Host-") && !config.isProduction) {
    throw new Error("the __Host- cookie prefix requires Secure, which development over HTTP cannot set");
  }
  if (config.isProduction && !config.session.cookieName.startsWith("__Host-")) {
    throw new Error("production sessions must use the __Host- cookie prefix");
  }
}

assertCookieName();
