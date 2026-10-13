// Static hygiene gate. Enforces the rules that unit tests structurally cannot:
// a rule about what must NOT appear in the source is not something the source
// can assert about itself (see secret.rs — an include_str! check matches its own
// string literals).
//
// Run: npm run check:hygiene   — and in CI on every commit.

import { readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, extname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const app = resolve(here, "..");
const core = resolve(app, "..", "core");
const root = resolve(app, "..", "..");

const failures = [];
const fail = (file, rule, detail) => failures.push({ file: relative(root, file), rule, detail });

/**
 * Strip comments before matching. These rules are about what the *code* does,
 * and the prose explaining a rule inevitably contains the very token it forbids.
 */
function stripComments(src) {
  const noBlock = src.replace(/\/\*[\s\S]*?\*\//g, " ");
  return noBlock
    .split("\n")
    .map((line) => line.replace(/(^|[^:])\/\/.*$/, "$1"))
    .join("\n");
}

function walk(dir, exts, skip = []) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (skip.some((s) => p.includes(s))) continue;
    if (statSync(p).isDirectory()) out.push(...walk(p, exts, skip));
    else if (exts.includes(extname(p))) out.push(p);
  }
  return out;
}

const rustFiles = walk(join(core, "src"), [".rs"]);
const extension = resolve(app, "..", "extension");
const tsFiles = [
  ...walk(join(app, "src"), [".ts", ".tsx"], ["core-pkg"]),
  // The browser extension handles caught logins: the same rules apply to it.
  ...walk(extension, [".ts"], ["dist", "node_modules", ".d.ts"]),
];

// ---------------------------------------------------------------- Rust rules

for (const file of rustFiles) {
  const raw = readFileSync(file, "utf8");
  const code = stripComments(raw);
  const beforeTests = code.split("#[cfg(test)]")[0];
  const unix = file.replace(/\\/g, "/");

  // 1. Secrets must never be printed.
  for (const macro of ["println!", "eprintln!", "dbg!", "print!"]) {
    if (beforeTests.includes(macro)) fail(file, "no-stdout-in-core", `${macro} in non-test code`);
  }

  // 2. unsafe is allowed only in the two modules that declare why.
  const allowsUnsafe = /#!\[allow\(unsafe_code\)\]/.test(code);
  const isUnsafeModule = /\/(wasm|mem_lock)\.rs$/.test(unix);
  if (allowsUnsafe && !isUnsafeModule) {
    fail(file, "unsafe-allowlist", "allow(unsafe_code) outside wasm.rs / mem_lock.rs");
  }
  if (!allowsUnsafe && !/#!\[forbid\(unsafe_code\)\]/.test(code) && !unix.endsWith("/lib.rs")) {
    fail(file, "unsafe-allowlist", "module declares neither forbid nor allow of unsafe_code");
  }

  // 3. The key type must stay uncopyable, unprintable and unserializable.
  if (unix.endsWith("/secret.rs")) {
    const decl = beforeTests.slice(0, beforeTests.indexOf("pub struct SecretKey"));
    const derives = decl.match(/#\[derive\([^)]*\)\]/g) ?? [];
    for (const d of derives) {
      if (/\b(Clone|Copy)\b/.test(d)) fail(file, "secretkey-no-clone", `SecretKey derives ${d}`);
      if (/\bDebug\b/.test(d)) fail(file, "secretkey-no-derived-debug", `SecretKey derives ${d}`);
      if (/\b(Serialize|Deserialize)\b/.test(d)) fail(file, "secretkey-no-serde", `SecretKey derives ${d}`);
    }
    for (const bad of ["impl Clone for SecretKey", "impl Copy for SecretKey", "impl Serialize for SecretKey"]) {
      if (beforeTests.includes(bad)) fail(file, "secretkey-no-clone", bad);
    }
  }

  // 4. The plaintext record type must use the redacted manual Debug.
  if (unix.endsWith("/record.rs")) {
    const at = beforeTests.indexOf("pub struct Record {");
    const decl = at >= 0 ? beforeTests.slice(0, at) : "";
    const lastDerive = decl.lastIndexOf("#[derive");
    if (lastDerive >= 0 && /\bDebug\b/.test(decl.slice(lastDerive))) {
      fail(file, "record-no-derived-debug", "Record derives Debug (must be the redacted manual impl)");
    }
  }
}

// ------------------------------------------------------------ TypeScript rules

const SECRET_SURFACE = ["vault/", "components/RecordDetail", "components/RecordEditor", "components/Generator", "/extension/"];

for (const file of tsFiles) {
  const code = stripComments(readFileSync(file, "utf8"));
  const unix = file.replace(/\\/g, "/");

  // 5. Nothing on the secret-handling path may log.
  if (SECRET_SURFACE.some((s) => unix.includes(s))) {
    const m = code.match(/console\.(log|info|warn|error|debug|trace|dir|table)\s*\(/);
    if (m) fail(file, "no-console-on-secret-path", m[0]);
  }

  // 6. Outbound network is confined to one module, which talks only to this
  //    app's own origin (Part VI §5). Everything else must have no network at all.
  const NETWORK_MODULE = "vault/api.ts";
  for (const bad of ["fetch(", "XMLHttpRequest", "navigator.sendBeacon", "new EventSource", "new WebSocket"]) {
    if (code.includes(bad) && !unix.endsWith(NETWORK_MODULE)) {
      fail(file, "network-allowlist", `${bad} outside ${NETWORK_MODULE}`);
    }
  }
  // The one networking module may only address a same-origin path.
  if (unix.endsWith(NETWORK_MODULE)) {
    const absolute = code.match(/["'`]https?:\/\/[^"'`]+["'`]/g) ?? [];
    for (const u of absolute) fail(file, "network-allowlist", `absolute URL in the API client: ${u}`);
  }

  // 7. Secrets must not be written to browser storage. Two modules may write,
  //    and only these two:
  //      vault/settings.ts — the lock and clipboard preferences
  //      vault/context.ts  — a one-byte sentinel, written and immediately
  //                          removed, to test whether storage works at all
  //      vault/resume.ts   — the website tab's resume key (owner decision
  //                          2026-10-13): sessionStorage only, dies with the tab,
  //                          useless without the sealed blob the worker keeps
  const STORAGE_WRITERS = ["vault/settings.ts", "vault/context.ts", "vault/resume.ts"];
  if (
    /localStorage\.setItem|sessionStorage\.setItem/.test(code) &&
    !STORAGE_WRITERS.some((m) => unix.endsWith(m))
  ) {
    fail(file, "storage-allowlist", `writes to web storage outside ${STORAGE_WRITERS.join(" / ")}`);
  }

  // 8. Math.random must never appear anywhere near this product.
  if (code.includes("Math.random")) fail(file, "no-math-random", "Math.random()");
}

// ------------------------------------------------- production-bundle assertions

try {
  const bundles = walk(join(app, "dist", "assets"), [".js"]);
  for (const file of bundles) {
    const src = readFileSync(file, "utf8");
    // The dev-only IPC recorder must be stripped from production.
    if (src.includes("__snsIpcLog")) fail(file, "no-dev-hooks-in-prod", "__snsIpcLog present in dist bundle");
  }
  if (bundles.length === 0) console.log("note: dist/assets has no bundles; skipped production checks");
} catch {
  console.log("note: dist/ not built; skipped production-bundle checks");
}

// ---------------------------------------------------------------------- report

if (failures.length > 0) {
  console.error(`\n✗ hygiene gate: ${failures.length} violation(s)\n`);
  for (const f of failures) console.error(`  [${f.rule}] ${f.file}\n      ${f.detail}`);
  console.error("");
  process.exit(1);
}
console.log(`✓ hygiene gate clean — ${rustFiles.length} Rust files, ${tsFiles.length} TypeScript files`);
