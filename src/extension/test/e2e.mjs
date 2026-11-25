// End-to-end check of the SNS Vault browser extension, in a throwaway browser
// profile. Drives Edge (or any Chromium that still honours --load-extension)
// over the DevTools protocol — no packages — records every error and warning
// from every extension context, and walks the save / fill / unlock flows.
//
// Needs: the API (sns-vault-api, :8787) and the practice page (:5190) running,
// a built extension (npm run build:extension), and a test account that already
// has a vault with one login for http://127.0.0.1:5190.
//
//   SNS_E2E_EMAIL=... SNS_E2E_PASSWORD=... node src/extension/test/e2e.mjs [steps]
//
// Test credentials only (the demo database). Optional: SNS_E2E_BROWSER (path to
// the browser), [steps] = comma-separated step numbers to run.
//
// Windows notes: the profile goes under %TEMP%\sxe-prof-* — a short path, as
// IndexedDB for extension origins fails under very deep paths — and the browser
// is killed by command line afterwards (its crash handler outlives the parent).

import { spawn, spawnSync } from "node:child_process";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const email = process.env.SNS_E2E_EMAIL;
const password = process.env.SNS_E2E_PASSWORD;
if (!email || !password) {
  console.error("Set SNS_E2E_EMAIL and SNS_E2E_PASSWORD (a test account on the demo database).");
  process.exit(2);
}
const only = process.argv[2] ? process.argv[2].split(",") : null;
const browserExe = process.env.SNS_E2E_BROWSER ?? "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe";
const extDir = resolve(dirname(fileURLToPath(import.meta.url)), "..", "dist");
const EXT = "ooemlihfpiaagakieododcpeailcfhpj";
const SITE = "http://127.0.0.1:5190";
const PORT = 9333;
const PROFILE_TAG = "sxe-prof";
const profile = join(tmpdir(), `${PROFILE_TAG}-${Date.now()}`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function killBrowser() {
  if (process.platform === "win32") {
    spawnSync(
      "powershell",
      [
        "-NoProfile",
        "-Command",
        `Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*${PROFILE_TAG}-*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }`,
      ],
      { stdio: "ignore" },
    );
  } else {
    browser?.kill("SIGKILL");
  }
}

let browser = null;
killBrowser(); // a leftover test browser on the same port would hijack this run
mkdirSync(profile, { recursive: true });
browser = spawn(
  browserExe,
  [
    `--user-data-dir=${profile}`,
    `--load-extension=${extDir}`,
    `--disable-extensions-except=${extDir}`,
    `--remote-debugging-port=${PORT}`,
    "--headless=new",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-gpu",
    "--window-size=1200,900",
    "about:blank",
  ],
  { stdio: "ignore" },
);

// ------------------------------------------------------------------ DevTools protocol
let ws;
for (let i = 0; i < 60 && !ws; i++) {
  try {
    const v = await (await fetch(`http://127.0.0.1:${PORT}/json/version`)).json();
    ws = new WebSocket(v.webSocketDebuggerUrl);
  } catch {
    await sleep(250);
  }
}
if (!ws) throw new Error("browser did not start");
await new Promise((r) => ws.addEventListener("open", r, { once: true }));

let nextId = 1;
const waiting = new Map();
const handlers = [];
ws.addEventListener("message", (ev) => {
  const m = JSON.parse(ev.data);
  if (m.id && waiting.has(m.id)) {
    const { resolve: ok, reject } = waiting.get(m.id);
    waiting.delete(m.id);
    m.error ? reject(new Error(m.error.message)) : ok(m.result);
  } else if (m.method) for (const h of handlers) h(m);
});
const send = (method, params = {}, sessionId) =>
  new Promise((ok, reject) => {
    const id = nextId++;
    waiting.set(id, { resolve: ok, reject });
    setTimeout(() => waiting.delete(id) && reject(new Error(`no answer to ${method}`)), 15000);
    ws.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
  });

// ------------------------------------------------------------------ what went wrong, anywhere
const sessions = new Map(); // sessionId -> { type, url, targetId }
const problems = [];
const short = (u) => (u || "").replace(`chrome-extension://${EXT}/`, "ext:/");
function note(kind, sid, text) {
  const t = sessions.get(sid);
  const line = `[${kind}] ${t ? `${t.type} ${short(t.url)}` : "browser"} :: ${String(text).slice(0, 400)}`;
  if (!problems.includes(line)) problems.push(line);
  console.log("   !", line);
}
const attached = new Set();
handlers.push((m) => {
  const p = m.params;
  switch (m.method) {
    case "Target.attachedToTarget":
      sessions.set(p.sessionId, { type: p.targetInfo.type, url: p.targetInfo.url, targetId: p.targetInfo.targetId });
      for (const [method, params] of [
        ["Runtime.enable", {}],
        ["Log.enable", {}],
        ["Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: false, flatten: true }],
        ["Runtime.runIfWaitingForDebugger", {}],
      ])
        send(method, params, p.sessionId).catch(() => {});
      break;
    case "Target.detachedFromTarget":
      sessions.delete(p.sessionId);
      break;
    case "Target.targetDestroyed":
      for (const [sid, t] of sessions) if (t.targetId === p.targetId) sessions.delete(sid);
      break;
    case "Target.targetCreated":
    case "Target.targetInfoChanged": {
      const t = p.targetInfo;
      for (const s of sessions.values()) if (s.targetId === t.targetId) s.url = t.url;
      // Extension workers and hidden pages are not auto-attached from the browser: attach on sight.
      if (!attached.has(t.targetId) && !t.attached && ["service_worker", "page", "iframe", "shared_worker", "worker", "other", "background_page"].includes(t.type)) {
        attached.add(t.targetId);
        send("Target.attachToTarget", { targetId: t.targetId, flatten: true }).catch(() => {});
      }
      break;
    }
    case "Runtime.exceptionThrown": {
      const d = p.exceptionDetails;
      note("exception", m.sessionId, `${d.exception?.description ?? d.text} @${short(d.url)}:${d.lineNumber}`);
      break;
    }
    case "Runtime.consoleAPICalled":
      if (["error", "warning", "assert"].includes(p.type)) note(`console.${p.type}`, m.sessionId, p.args.map((a) => a.value ?? a.description ?? "").join(" "));
      break;
    case "Log.entryAdded":
      if (["error", "warning"].includes(p.entry.level) && !/favicon\.ico/.test(p.entry.url ?? "")) note(`log.${p.entry.level}`, m.sessionId, `${p.entry.text} ${short(p.entry.url)}`);
      break;
  }
});
await send("Target.setDiscoverTargets", { discover: true });
await send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: false, flatten: true });

// ------------------------------------------------------------------ helpers
const H = `
  window.__t = (s) => [...document.querySelectorAll("button, a")].find(b => b.textContent.trim().includes(s));
  window.__click = (s) => { const b = __t(s); if (!b) throw new Error("no button " + s); b.click(); return true; };
  window.__set = (el, v) => { Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(el, v); el.dispatchEvent(new Event("input", {bubbles:true})); el.dispatchEvent(new Event("change", {bubbles:true})); };
  true`;
const sessionFor = (pred) => {
  for (const [sid, t] of sessions) if (pred(t)) return sid;
  return null;
};
async function waitSession(pred, ms = 15000) {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(200)) {
    const s = sessionFor(pred);
    if (s) return s;
  }
  throw new Error("target did not appear");
}
/** Evaluate in a session — or in whatever session a lookup returns now (the cards are rebuilt on each show). */
async function evalIn(where, expr) {
  const sid = typeof where === "function" ? where() : where;
  if (!sid) throw new Error("frame not open");
  await send("Runtime.evaluate", { expression: H }, sid).catch(() => {});
  const r = await send("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true, userGesture: true }, sid);
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
  return r.result.value;
}
async function waitFor(where, expr, ms = 20000, label = expr) {
  let last;
  for (const end = Date.now() + ms; Date.now() < end; await sleep(300)) {
    try {
      last = await evalIn(where, expr);
      if (last) return last;
    } catch (e) {
      last = e.message;
    }
  }
  throw new Error(`timed out: ${label} (last: ${JSON.stringify(last)?.slice(0, 200)})`);
}
async function openTab(url) {
  const { targetId } = await send("Target.createTarget", { url });
  return { targetId, sid: await waitSession((t) => t.targetId === targetId) };
}
const text = (where) => evalIn(where, "document.body ? document.body.innerText : ''");
const frameNow = (page) => () => {
  let last = null;
  for (const [sid, t] of sessions) if (t.type === "iframe" && t.url.includes(`${EXT}/${page}`)) last = sid;
  return last;
};
async function waitFrame(page, ms = 10000) {
  const lookup = frameNow(page);
  await waitFor(lookup, "true", ms, `${page} card`);
  return lookup;
}
const setValues = (pairs) =>
  `(() => { const s = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set; ${pairs
    .map(([sel, v]) => `{ const el = document.querySelector(${JSON.stringify(sel)}); s.call(el, ${JSON.stringify(v)}); el.dispatchEvent(new Event("input", {bubbles:true})); }`)
    .join(" ")} return true; })()`;
async function refocus(page, selector) {
  await evalIn(page.sid, `document.querySelector(${JSON.stringify(selector)}).blur(); true`);
  await sleep(1700); // past the page script's 1.5 s gap between offers
  await evalIn(page.sid, `document.querySelector(${JSON.stringify(selector)}).focus(); true`);
}


/** SNS_E2E_SHOTS=<folder>: save a picture of the popup at key moments, to look at the design. */
async function shot(where, name) {
  const dir = process.env.SNS_E2E_SHOTS;
  if (!dir) return;
  mkdirSync(dir, { recursive: true });
  await send("Emulation.setDeviceMetricsOverride", { width: 360, height: 640, deviceScaleFactor: 2, mobile: false }, where).catch(() => {});
  await sleep(300);
  const h = await evalIn(where, "Math.ceil(document.querySelector('main').getBoundingClientRect().bottom) + 2").catch(() => 640);
  const { data } = await send("Page.captureScreenshot", { format: "png", clip: { x: 0, y: 0, width: 360, height: h, scale: 1 } }, where);
  writeFileSync(join(dir, `${name}.png`), Buffer.from(data, "base64"));
}

const results = [];
const RUN = Date.now().toString(36).slice(-5);
const ADDED = `added-${RUN}`;
const TYPED = `typed-${RUN}@example.test`;
let vault, site;

async function step(name, fn) {
  if (only && !only.includes(name.split(" ")[0])) return;
  console.log(`\n== ${name}`);
  const before = problems.length;
  try {
    const out = await fn();
    results.push(`PASS ${name}${out ? ` — ${out}` : ""}`);
  } catch (e) {
    results.push(`FAIL ${name} — ${e.message}`);
    if (vault) console.log("   vault tab shows:", (await text(vault.sid).catch((x) => x.message)).replace(/\s+/g, " ").slice(-500));
  }
  if (problems.length > before) results.push(`     (${problems.length - before} error line(s) during this step)`);
  console.log("  ", results[results.length - 1]);
}

// ------------------------------------------------------------------ the flows
await sleep(5000);

await step("1 extension starts (background + hidden vault page)", async () => {
  const ts = (await send("Target.getTargets")).targetInfos;
  if (!ts.some((t) => t.type === "service_worker" && t.url.includes(EXT))) throw new Error("no background service worker");
  if (!ts.some((t) => t.url.includes(`${EXT}/vault/keepalive.html`))) throw new Error("hidden vault page not open");
  return "service worker + hidden vault page up";
});

await step("2 vault tab opens on Welcome", async () => {
  vault = await openTab(`chrome-extension://${EXT}/vault/index.html`);
  await waitFor(vault.sid, `!!__t("I already have an account")`, 20000, "welcome screen");
  return "welcome shown";
});

await step("3 sign in with email + password (new device)", async () => {
  await evalIn(vault.sid, `__click("I already have an account")`);
  await waitFor(vault.sid, `!!document.querySelector('input[type=email]')`);
  await evalIn(vault.sid, setValues([["input[type=email]", email], ["input[type=password]", password]]));
  await evalIn(vault.sid, `document.querySelector('form').requestSubmit(); true`);
  await waitFor(vault.sid, `document.body.innerText.includes("Lock vault")`, 90000, "vault open");
  return "vault open";
});

await step("4 refresh keeps the extension vault open", async () => {
  await evalIn(vault.sid, "location.reload(); true").catch(() => {});
  await sleep(1500);
  vault.sid = await waitSession((t) => t.targetId === vault.targetId);
  await waitFor(vault.sid, `document.body.innerText.includes("Lock vault")`, 20000, "still open after refresh");
  return "still open";
});

await step("5 tapping a login field shows saved logins", async () => {
  site = await openTab(`${SITE}/`);
  await waitFor(site.sid, `!!document.querySelector('#password')`);
  await sleep(800);
  await evalIn(site.sid, `document.querySelector('#password').focus(); true`);
  const f = await waitFrame("fill.html");
  const body = await waitFor(f, `document.querySelector('#list') && document.body.innerText`, 8000, "card text");
  if (!body.includes("Add a login")) throw new Error("no Add button: " + body);
  return body.split("\n").filter(Boolean)[2] ?? "";
});

await step("6 + Add a login saves, fills and shows in the vault tab", async () => {
  const f = frameNow("fill.html");
  await evalIn(f, `__click("Add a login")`);
  await waitFor(f, `!!document.querySelector('.add-form')`);
  await evalIn(f, `__set(document.querySelector('.add-form input'), ${JSON.stringify(ADDED)}); __click("Make a strong one"); document.querySelector('.add-form').requestSubmit(); true`);
  await waitFor(site.sid, `document.querySelector('#email').value === ${JSON.stringify(ADDED)} && document.querySelector('#password').value.length >= 12`, 15000, "page filled");
  await waitFor(vault.sid, `document.body.innerText.includes(${JSON.stringify(ADDED)})`, 15000, "vault tab lists it");
  if (process.env.SNS_E2E_DIAG) {
    const count = `fetch("http://127.0.0.1:8787/v1/sync?since=0", { credentials: "include", headers: { "x-sns-client": "extension" } }).then((r) => r.json()).then((d) => (d.records ?? []).length)`;
    const before = await evalIn(vault.sid, count);
    let after = before;
    for (let i = 0; i < 18 && after === before; i++) {
      await sleep(5000);
      after = await evalIn(vault.sid, count);
    }
    const sync = await evalIn(vault.sid, `document.querySelector("details") ? (document.querySelector("details").open = true, document.body.innerText.slice(0, 600)) : "no alarm"`);
    console.log("   DIAG server records", before, "->", after, "|", sync.replace(/\s+/g, " "));
  }
  return "saved + filled + listed";
});

await step("7 picking a saved login fills the page", async () => {
  await evalIn(site.sid, setValues([["#email", ""], ["#password", ""]]));
  await refocus(site, "#password");
  const f = await waitFrame("fill.html");
  await waitFor(f, `document.body.innerText.includes(${JSON.stringify(ADDED)})`, 8000, "login listed in card");
  await evalIn(f, `[...document.querySelectorAll('#list button')].find(b => b.textContent.includes(${JSON.stringify(ADDED)})).click(); true`);
  await waitFor(site.sid, `document.querySelector('#email').value === ${JSON.stringify(ADDED)} && document.querySelector('#password').value.length >= 12`, 10000, "fields filled");
  return "username + password filled";
});

await step("8 typing a new login and signing in asks to save", async () => {
  await evalIn(site.sid, setValues([["#email", TYPED], ["#password", "Typed-Pass-9911"]]));
  await evalIn(site.sid, `document.querySelector('#form').requestSubmit(); true`);
  const p = await waitFrame("prompt.html", 12000);
  await waitFor(p, `document.body.innerText.includes("Save")`, 8000, "prompt text");
  await evalIn(p, `__click("Save")`);
  await waitFor(vault.sid, `document.body.innerText.includes(${JSON.stringify(TYPED)})`, 15000, "vault tab lists it");
  return "asked, saved, listed";
});

await step("9 locked vault: unlock from the card", async () => {
  await evalIn(vault.sid, `(document.querySelector('[aria-label="Lock the vault now"]') || __t("Lock")).click(); true`);
  await waitFor(vault.sid, `!!document.querySelector('input[type=password]')`, 10000, "vault tab locked");
  await evalIn(site.sid, "location.reload(); true").catch(() => {});
  await sleep(1500);
  site.sid = await waitSession((t) => t.targetId === site.targetId);
  await waitFor(site.sid, `!!document.querySelector('#password')`);
  await sleep(500);
  await evalIn(site.sid, `document.querySelector('#password').focus(); true`);
  const f = await waitFrame("fill.html");
  await waitFor(f, `!!document.querySelector('.pw-form input')`, 8000, "unlock box");
  await evalIn(f, `__set(document.querySelector('.pw-form input'), ${JSON.stringify(password)}); document.querySelector('.pw-form').requestSubmit(); true`);
  await waitFor(f, `document.body.innerText.includes(${JSON.stringify(ADDED)})`, 60000, "logins after unlock");
  return "unlocked in the card; logins shown";
});

await step("10 vault tab follows the unlock done in the card", async () => {
  await waitFor(vault.sid, `document.body.innerText.includes("Lock vault")`, 8000, "vault tab open");
  return "vault tab open";
});

await step("11 sign-up page offers a strong password", async () => {
  const s = await openTab(`${SITE}/signup.html`);
  await waitFor(s.sid, `!!document.querySelector('#pw')`);
  await sleep(600);
  await evalIn(s.sid, `document.querySelector('#pw').focus(); true`);
  const f = await waitFrame("fill.html");
  await waitFor(f, `document.body.innerText.includes("strong password")`, 8000, "suggest card");
  await evalIn(f, `__click("Use it")`);
  await waitFor(s.sid, `document.querySelector('#pw').value.length >= 12 && document.querySelector('#pw').value === document.querySelector('#pw2').value`, 8000, "both fields filled");
  return "made password put in both fields";
});

await step("12 toolbar popup opens", async () => {
  const p = await openTab(`chrome-extension://${EXT}/popup.html`);
  await sleep(1500);
  return (await text(p.sid)).split("\n").filter(Boolean).slice(0, 2).join(" | ");
});

// ---- the toolbar popup (opened as a tab here; "for this site" is covered by asking for a tab directly)
let pop;
const swSession = () => sessionFor((x) => x.type === "service_worker" && x.url.includes(EXT));

await step("14 popup: open vault shows email, search and copy", async () => {
  pop = await openTab(`chrome-extension://${EXT}/popup.html`);
  const who = await waitFor(pop.sid, `!document.getElementById('open').hidden && document.getElementById('who').textContent`, 20000, "popup open state");
  if (!who.includes(email)) throw new Error("who line: " + who);
  await shot(pop.sid, "popup-open");
  await evalIn(pop.sid, `__set(document.getElementById('search'), ${JSON.stringify(ADDED)}); true`);
  await waitFor(pop.sid, `!document.getElementById('results').hidden && document.getElementById('results-list').innerText.includes(${JSON.stringify(ADDED)})`, 8000, "search result");
  await evalIn(pop.sid, `document.querySelector('#results-list button.icon').click(); true`);
  const t = await waitFor(pop.sid, `!document.getElementById('toast').hidden && document.getElementById('toast').textContent`, 8000, "copied toast");
  if (!/copied/i.test(t)) throw new Error("toast: " + t);
  return `${who} | ${t}`;
});

await step("15 popup: lock, then unlock in the popup", async () => {
  await evalIn(pop.sid, `document.getElementById('lock').click(); true`);
  await waitFor(pop.sid, `!document.getElementById('locked').hidden`, 8000, "locked state");
  await shot(pop.sid, "popup-locked");
  await evalIn(pop.sid, `__set(document.getElementById('unlock-pw'), ${JSON.stringify(password)}); document.getElementById('unlock-form').requestSubmit(); true`);
  await waitFor(pop.sid, `!document.getElementById('open').hidden`, 60000, "open again");
  await waitFor(vault.sid, `document.body.innerText.includes("Lock vault")`, 8000, "vault tab followed");
  return "locked, unlocked, vault tab followed";
});

await step("16 popup: Fill puts a login into the site", async () => {
  const s = await openTab(`${SITE}/`);
  await waitFor(s.sid, `!!document.querySelector('#password')`);
  await sleep(800);
  const tabId = await evalIn(swSession(), `chrome.tabs.query({ url: ${JSON.stringify(`${SITE}/*`)} }).then((ts) => ts[ts.length - 1].id)`);
  const id = await evalIn(pop.sid, `chrome.runtime.sendMessage({ t: "popup:search", query: ${JSON.stringify(ADDED)} }).then((r) => r[0].id)`);
  const r = await evalIn(pop.sid, `chrome.runtime.sendMessage({ t: "popup:fill", tabId: ${tabId}, id: ${JSON.stringify(id)} })`);
  if (!r?.ok) throw new Error("popup:fill answered " + JSON.stringify(r));
  await waitFor(s.sid, `document.querySelector('#email').value === ${JSON.stringify(ADDED)} && document.querySelector('#password').value.length >= 12`, 8000, "site filled");
  return "filled from the popup";
});

await step("17 popup: make a strong password", async () => {
  await evalIn(pop.sid, `document.getElementById('gen-open').click(); true`);
  const pw = await waitFor(pop.sid, `document.getElementById('gen-pw').textContent`, 5000, "made password");
  if (pw.length < 16) throw new Error("too short: " + pw.length);
  await evalIn(pop.sid, `document.getElementById('add-open').hidden = false; document.getElementById('add-open').click(); true`);
  await shot(pop.sid, "popup-add-and-make");
  return `made a ${pw.length}-character password`;
});

await step("17b \"Never for this site\", then \"Ask again here\" from the popup", async () => {
  const s = await openTab(`${SITE}/`);
  await waitFor(s.sid, `!!document.querySelector('#password')`);
  await sleep(800);
  await evalIn(s.sid, setValues([["#email", `never-${RUN}@example.test`], ["#password", "Never-Pass-4411"]]));
  await evalIn(s.sid, `document.querySelector('#form').requestSubmit(); true`);
  const p = await waitFrame("prompt.html", 12000);
  await evalIn(p, `document.getElementById('never').click(); true`);
  const tabId = await evalIn(swSession(), `chrome.tabs.query({ url: ${JSON.stringify(`${SITE}/*`)} }).then((ts) => ts[ts.length - 1].id)`);
  const count = () => evalIn(pop.sid, `chrome.runtime.sendMessage({ t: "popup:state" }).then((r) => r.neverCount)`);
  const before = await waitFor(pop.sid, `chrome.runtime.sendMessage({ t: "popup:state" }).then((r) => r.neverCount)`, 8000, "never list has the site");
  // Same site again: no question this time.
  await evalIn(s.sid, `location.reload(); true`).catch(() => {});
  await sleep(1500);
  s.sid = await waitSession((t) => t.targetId === s.targetId);
  await waitFor(s.sid, `!!document.querySelector('#password')`);
  await sleep(600);
  await evalIn(s.sid, setValues([["#email", `never2-${RUN}@example.test`], ["#password", "Never-Pass-5522"]]));
  await evalIn(s.sid, `document.querySelector('#form').requestSubmit(); true`);
  await sleep(3000);
  if (frameNow("prompt.html")()) throw new Error("asked to save on a never site");
  await evalIn(pop.sid, `chrome.runtime.sendMessage({ t: "popup:never-undo", tabId: ${tabId} })`);
  const after = await count();
  if (!(after < before)) throw new Error(`never count ${before} -> ${after}`);
  return `not asked on a never site; undo: ${before} -> ${after}`;
});

await step("17c deleting a login reaches the online copy", async () => {
  const id = await evalIn(pop.sid, `chrome.runtime.sendMessage({ t: "popup:search", query: ${JSON.stringify(ADDED)} }).then((r) => r[0]?.id)`);
  if (!id) throw new Error("login to delete not found");
  // The list entry is a button; take the innermost one that names the login.
  await evalIn(vault.sid, `[...document.querySelectorAll("button")].filter((b) => b.textContent.includes(${JSON.stringify(ADDED)})).pop().click(); true`);
  await waitFor(vault.sid, `!!__t("Delete")`, 8000, "Delete button");
  await evalIn(vault.sid, `__click("Delete")`);
  await waitFor(vault.sid, `!!__t("Yes, delete")`, 5000, "confirm delete");
  await evalIn(vault.sid, `__click("Yes, delete")`);
  await waitFor(vault.sid, `!document.body.innerText.includes(${JSON.stringify(ADDED)})`, 8000, "gone from the vault tab");
  // The next background sync (at most a minute) sends the deletion.
  const flat = (x) => String(x).toLowerCase().replace(/-/g, "");
  const onServer = `fetch("http://127.0.0.1:8787/v1/sync?since=0", { credentials: "include", headers: { "x-sns-client": "extension" } })
    .then((r) => r.json()).then((d) => (d.records ?? []).find((r) => String(r.id).toLowerCase().replace(/-/g, "") === ${JSON.stringify(flat(id))}))
    .then((r) => r && r.is_tombstone)`;
  try {
    await waitFor(vault.sid, onServer, 150000, "tombstone on the server"); // a minute between syncs, plus one retry if another device published first
  } catch (e) {
    const all = await evalIn(vault.sid, `fetch("http://127.0.0.1:8787/v1/sync?since=0", { credentials: "include", headers: { "x-sns-client": "extension" } }).then((r) => r.json()).then((d) => JSON.stringify((d.records ?? []).map((r) => [String(r.id).slice(0, 8), r.revision, r.is_tombstone])))`).catch((x) => x.message);
    const alarm = await evalIn(vault.sid, `document.querySelector("details") ? (document.querySelector("details").open = true, document.body.innerText.slice(0, 500)) : "no alarm"`).catch((x) => x.message);
    throw new Error(`${e.message} | wanted ${String(id).slice(0, 8)} | server: ${all} | ${String(alarm).replace(/\s+/g, " ")}`);
  }
  return "deleted here, tombstone on the online copy";
});

await step("17d Team: the organisation screen works in the extension", async () => {
  await evalIn(vault.sid, `[...document.querySelectorAll("button.rail-item")].find((b) => b.textContent.includes("Team")).click(); true`);
  // Either an organisation the account belongs to, or the "create one" screen — both load from the server.
  const shown = await waitFor(
    vault.sid,
    `document.querySelector(".org-head h2")?.textContent || (document.body.innerText.includes("Use SNS Vault with your team") && "no organisation yet")`,
    15000,
    "team screen",
  );
  if (!(await evalIn(vault.sid, `document.body.innerText.includes("Have an invitation?")`))) throw new Error("no paste-an-invitation box");
  return `shows: ${shown}`;
});

await step("17e a shared password is offered and filled on its site", async () => {
  const SHARED_USER = `shared-${RUN}`;
  // Through the vault's own Team screen: open (or create) a shared vault and save a login for the practice site in it.
  await evalIn(vault.sid, `[...document.querySelectorAll("button.rail-item")].find((b) => b.textContent.includes("Team")).click(); true`);
  await waitFor(vault.sid, `document.body.innerText.includes("Shared vaults")`, 20000, "shared vaults card");
  const hasOne = await waitFor(
    vault.sid,
    `(() => { const b = [...document.querySelectorAll(".org-people li")].find((l) => /password/.test(l.innerText) && l.querySelector("button")); if (b) return "yes"; return document.querySelector('input[aria-label="New shared vault name"]') ? "no" : ""; })()`,
    20000,
    "shared vault list",
  );
  if (hasOne === "no") {
    await evalIn(vault.sid, `__set(document.querySelector('input[aria-label="New shared vault name"]'), "E2E shared"); [...document.querySelectorAll("button")].find((b) => b.textContent.includes("Create shared vault")).click(); true`);
  } else {
    await evalIn(vault.sid, `[...document.querySelectorAll(".org-people li")].find((l) => /password/.test(l.innerText) && l.querySelector("button")).querySelector("button").click(); true`);
  }
  await waitFor(vault.sid, `!!__t("+ Add a password")`, 20000, "shared vault open");
  await evalIn(vault.sid, `__click("+ Add a password")`);
  await waitFor(vault.sid, `!!document.querySelector(".shared-editor")`, 5000, "editor");
  await evalIn(
    vault.sid,
    `(() => { const f = document.querySelector(".shared-editor"); const i = f.querySelectorAll("input"); __set(i[0], "Practice (shared)"); __set(i[1], ${JSON.stringify(SHARED_USER)}); __set(i[2], "Shared-Fill-9921"); __set(i[3], ${JSON.stringify(SITE)}); f.requestSubmit(); return true; })()`,
  );
  await waitFor(vault.sid, `document.body.innerText.includes("Practice (shared)")`, 20000, "saved in the shared vault");
  // On the site: the card offers it, with its shared vault's name, and fills it.
  const s = await openTab(`${SITE}/`);
  await waitFor(s.sid, `!!document.querySelector('#password')`);
  await sleep(800);
  await evalIn(s.sid, `document.querySelector('#password').focus(); true`);
  const f = await waitFrame("fill.html");
  const label = await waitFor(f, `[...document.querySelectorAll('#list button')].map((b) => b.textContent).find((t) => t.includes(${JSON.stringify(SHARED_USER)}))`, 10000, "shared login in the card");
  await evalIn(f, `[...document.querySelectorAll('#list button')].find((b) => b.textContent.includes(${JSON.stringify(SHARED_USER)})).click(); true`);
  await waitFor(s.sid, `document.querySelector('#email').value === ${JSON.stringify(SHARED_USER)} && document.querySelector('#password').value === "Shared-Fill-9921"`, 10000, "filled from the shared vault");
  return `card showed "${label.replace(/\s+/g, " ").trim()}"; filled`;
});

await step("18 a tab left open while the extension reloads stays quiet", async () => {
  const t = await openTab(`${SITE}/`);
  await waitFor(t.sid, `!!document.querySelector('#password')`);
  await sleep(800);
  const sw = sessionFor((x) => x.type === "service_worker" && x.url.includes(EXT));
  if (!sw) throw new Error("no service worker session");
  await evalIn(sw, "setTimeout(() => chrome.runtime.reload(), 50); true").catch(() => {});
  await sleep(4000);
  const before = problems.length;
  // Use the old page the way a person would: focus, tap, type, sign in.
  await evalIn(t.sid, `document.querySelector('#email').focus(); document.querySelector('#password').focus(); document.querySelector('#password').click(); true`);
  await evalIn(t.sid, setValues([["#email", "x@example.test"], ["#password", "pw-123456"]]));
  await evalIn(t.sid, `document.querySelector('#form button').click(); true`);
  await sleep(2500);
  const fresh = problems.slice(before);
  if (fresh.length) throw new Error(fresh.join(" || "));
  return "no errors from the orphaned page script";
});

await sleep(1500);
console.log("\n================ RESULTS");
for (const r of results) console.log(r);
console.log(`\n================ ERRORS / WARNINGS (${problems.length})`);
for (const p of problems) console.log(p);
ws.close();
killBrowser();
await sleep(1500);
rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 500 });
process.exit(results.some((r) => r.startsWith("FAIL")) || problems.length ? 1 : 0);
