// Build the vault app (src/app) into src/desktop/www for the desktop app.
//
//   node scripts/build-web.mjs                                        development
//   SNS_DESKTOP_API_BASE=https://api.<domain>/v1 SNS_PUBLIC_SITE=https://<domain>/ node scripts/build-web.mjs
//
// The desktop window runs at http(s)://tauri.localhost; the API gives it its own
// cross-site session cookie (server routes.js, DESKTOP_ORIGIN). The API's
// ALLOWED_ORIGINS must list http://tauri.localhost.
//
// The WebAssembly core must already be built (src/app: node scripts/build-core.mjs).

import { existsSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const desktop = resolve(here, "..");
const app = resolve(desktop, "..", "app");
const out = join(desktop, "www");

if (!existsSync(join(app, "src", "core-pkg"))) {
  console.error("The WebAssembly core is not built yet. In src/app run: node scripts/build-core.mjs");
  process.exit(1);
}

const isLocal = (u) => ["127.0.0.1", "localhost"].includes(new URL(u).hostname);
const apiBase = process.env.SNS_DESKTOP_API_BASE ?? "http://127.0.0.1:8787/v1";
const site = process.env.SNS_PUBLIC_SITE ?? "http://127.0.0.1:5180/";
for (const [name, url] of [["SNS_DESKTOP_API_BASE", apiBase], ["SNS_PUBLIC_SITE", site]]) {
  if (new URL(url).protocol !== "https:" && !isLocal(url)) {
    console.error(`${name} must be https:// for a real server (got ${url}).`);
    process.exit(1);
  }
}

const { build } = await import(pathToFileURL(createRequire(join(app, "package.json")).resolve("vite")).href);

rmSync(out, { recursive: true, force: true });
process.env.VITE_API_BASE = apiBase;
process.env.VITE_PUBLIC_SITE = site;
console.log(`› vault app for the desktop (server: ${new URL(apiBase).origin})`);
await build({
  root: app,
  base: "./",
  mode: "desktop",
  logLevel: "warn",
  build: { outDir: out, emptyOutDir: true },
});
console.log("✓ www ready");
