// Build the vault app (src/app) into src/mobile/www for the phone app, and write
// capacitor.config.json to match.
//
//   node scripts/build-web.mjs            development: the API on this computer
//   SNS_MOBILE_API_BASE=https://api.<domain>/v1 node scripts/build-web.mjs   release
//
// Development: the phone or emulator reaches this computer's API through
// `adb reverse tcp:8787 tcp:8787`, so both the app (http://localhost) and the
// API (http://localhost:8787) are "localhost" — the same site, and the session
// cookie works as it does on the website. The API's ALLOWED_ORIGINS must list
// http://localhost.
//
// Release: the API must be https, and the app is served as https://<host> on a
// host of the same site (capacitor.config.json server.hostname), so the session
// cookie stays a same-site cookie. The API's ALLOWED_ORIGINS must list it.
//
// The WebAssembly core must already be built (src/app: node scripts/build-core.mjs).

import { existsSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const mobile = resolve(here, "..");
const app = resolve(mobile, "..", "app");
const out = join(mobile, "www");

if (!existsSync(join(app, "src", "core-pkg"))) {
  console.error("The WebAssembly core is not built yet. In src/app run: node scripts/build-core.mjs");
  process.exit(1);
}

const apiBase = process.env.SNS_MOBILE_API_BASE ?? "http://localhost:8787/v1";
const api = new URL(apiBase);
const local = ["localhost", "127.0.0.1"].includes(api.hostname);
if (api.protocol !== "https:" && !local) {
  console.error(`SNS_MOBILE_API_BASE must be https:// for a real server (got ${api.origin}).`);
  process.exit(1);
}
// Release: the app's own address, a host on the same site as the API (e.g.
// app.<domain> next to api.<domain>). Development: plain localhost.
const appHost = process.env.SNS_MOBILE_APP_HOST ?? (local ? "localhost" : null);
if (!appHost) {
  console.error("Set SNS_MOBILE_APP_HOST to the app's host on the API's site (e.g. app.<domain>).");
  process.exit(1);
}

// Vite comes from the app's own install, so there is one copy of it.
const { build } = await import(pathToFileURL(createRequire(join(app, "package.json")).resolve("vite")).href);

rmSync(out, { recursive: true, force: true });
process.env.VITE_API_BASE = apiBase;
// Invitation links point at the public website (the only address anyone else can
// open). Development default: this computer's website.
process.env.VITE_PUBLIC_SITE = process.env.SNS_PUBLIC_SITE ?? "http://127.0.0.1:5180/";
if (new URL(process.env.VITE_PUBLIC_SITE).protocol !== "https:" && !["127.0.0.1", "localhost"].includes(new URL(process.env.VITE_PUBLIC_SITE).hostname)) {
  console.error("SNS_PUBLIC_SITE must be https:// for a real website.");
  process.exit(1);
}

console.log(`› vault app for the phone (server: ${api.origin}, app: ${local ? "http" : "https"}://${appHost})`);
await build({
  root: app,
  base: "./",
  mode: "mobile",
  logLevel: "warn",
  build: { outDir: out, emptyOutDir: true },
});

const config = {
  appId: "legal.soniandsoni.snsvault",
  appName: "SNS Vault",
  webDir: "www",
  server: local
    ? // Development only: plain http to this computer's API.
      { androidScheme: "http", hostname: appHost, cleartext: true }
    : { androidScheme: "https", hostname: appHost },
  android: {
    allowMixedContent: false,
    captureInput: true,
    // Inspecting the app from chrome://inspect: development builds only.
    webContentsDebuggingEnabled: local,
  },
};
writeFileSync(join(mobile, "capacitor.config.json"), `${JSON.stringify(config, null, 2)}\n`);
console.log(`✓ www ready; capacitor.config.json written (${local ? "development" : "release"})`);
