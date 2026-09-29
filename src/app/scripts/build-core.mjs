// Compile the Rust core to WebAssembly and generate its JS bindings.
//
//   src/core  --cargo-->  sns_vault_core.wasm  --wasm-bindgen-->  src/app/src/core-pkg/
//
// wasm-bindgen-cli must match the `wasm-bindgen` crate version in src/core/Cargo.toml
// exactly; a mismatch is refused rather than silently producing broken glue.

import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const app = resolve(here, "..");
const core = resolve(app, "..", "core");
const outDir = join(app, "src", "core-pkg");
const wasm = join(core, "target", "wasm32-unknown-unknown", "release", "sns_vault_core.wasm");

const sep = process.platform === "win32" ? ";" : ":";
const env = { ...process.env, PATH: `${join(homedir(), ".cargo", "bin")}${sep}${process.env.PATH}` };
const run = (cmd, args, cwd) => execFileSync(cmd, args, { cwd, env, stdio: "inherit", shell: process.platform === "win32" });
const capture = (cmd, args) => execFileSync(cmd, args, { env, encoding: "utf8", shell: process.platform === "win32" }).trim();

const lock = readFileSync(join(core, "Cargo.lock"), "utf8");
const crateVersion = /name = "wasm-bindgen"\r?\nversion = "([^"]+)"/.exec(lock)?.[1];
const cliVersion = capture("wasm-bindgen", ["--version"]).split(/\s+/)[1];
if (!crateVersion || crateVersion !== cliVersion) {
  console.error(`wasm-bindgen mismatch: crate ${crateVersion ?? "?"} vs cli ${cliVersion}.`);
  console.error(`Install the matching CLI: cargo install wasm-bindgen-cli --version ${crateVersion} --locked`);
  process.exit(1);
}

console.log("› cargo build (wasm32, release)");
run("cargo", ["build", "--release", "--target", "wasm32-unknown-unknown", "--locked"], core);
if (!existsSync(wasm)) {
  console.error(`expected ${wasm}`);
  process.exit(1);
}

console.log("› wasm-bindgen --target web");
run("wasm-bindgen", [wasm, "--target", "web", "--out-dir", outDir], app);
console.log(`✓ core ready in ${outDir}`);
