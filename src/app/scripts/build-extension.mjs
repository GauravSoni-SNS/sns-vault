// Build the SNS Vault browser extension into src/extension/dist — a folder
// Chrome / Edge / Brave can load directly ("Load unpacked").
//
//   dist/vault/…      the SNS Vault app itself (same code as the website)
//   dist/background.js, content.js, prompt.js, popup.js
//   dist/manifest.json, prompt.html, prompt.css, popup.html, popup.css, icons/
//
// Run: npm run build:extension   (the WebAssembly core must already be built:
// npm run build, or node scripts/build-core.mjs)

import { cpSync, existsSync, mkdirSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "vite";

const here = dirname(fileURLToPath(import.meta.url));
const app = resolve(here, "..");
const ext = resolve(app, "..", "extension");
const out = join(ext, "dist");

if (!existsSync(join(app, "src", "core-pkg"))) {
  console.error("The WebAssembly core is not built yet. Run: node scripts/build-core.mjs");
  process.exit(1);
}

rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });

// 1. The vault app, with relative paths so it works from chrome-extension://<id>/vault/.
//    Its pages have no same-origin server, so it is told the server's address.
//    Development default: the local API. A release build must set
//    SNS_EXTENSION_API_BASE to the production address (https://<domain>/api/v1),
//    and that server's ALLOWED_ORIGINS must list chrome-extension://<the extension's id>.
process.env.VITE_API_BASE = process.env.SNS_EXTENSION_API_BASE ?? "http://127.0.0.1:8787/v1";
console.log(`› vault app (server: ${process.env.VITE_API_BASE})`);
await build({
  root: app,
  base: "./",
  mode: "extension",
  logLevel: "warn",
  build: { outDir: join(out, "vault"), emptyOutDir: true },
});

// 2. The extension's own scripts. Each is one self-contained file: a content
//    script cannot load modules, and the others are simplest that way too.
const scripts = [
  { name: "background", format: "es" },
  { name: "content", format: "iife" },
  { name: "prompt", format: "iife" },
  { name: "popup", format: "iife" },
  { name: "fill", format: "iife" },
];
for (const s of scripts) {
  console.log(`› ${s.name}.js`);
  await build({
    configFile: false,
    root: ext,
    logLevel: "warn",
    publicDir: false,
    build: {
      outDir: out,
      emptyOutDir: false,
      target: "es2022",
      minify: true,
      lib: {
        entry: join(ext, `${s.name}.ts`),
        formats: [s.format],
        name: `snsVault_${s.name}`,
        fileName: () => `${s.name}.js`,
      },
    },
  });
}

// 3. Static files.
for (const f of ["manifest.json", "prompt.html", "prompt.css", "popup.html", "popup.css", "fill.html", "fill.css"]) cpSync(join(ext, f), join(out, f));
mkdirSync(join(out, "icons"));
for (const f of ["favicon-32.png", "icon-192.png", "icon-512.png"]) cpSync(join(app, "public", f), join(out, "icons", f));

console.log(`✓ extension ready in ${out}`);
console.log("  Chrome / Edge: open chrome://extensions → turn on Developer mode → Load unpacked → choose that folder.");
