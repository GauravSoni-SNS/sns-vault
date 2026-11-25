// The toolbar button's window (wireframe "Extension — toolbar popup"): who is
// signed in, unlock or lock, the logins for the site you're on (Fill / Copy),
// search the whole vault, save a new login, make a strong password — and the
// passwords made for sign-up forms that were never saved, so an account is
// never left with a password nobody has a copy of.
//
// It sees titles and usernames only. A password goes from the vault straight
// into the page (Fill) or onto the clipboard (Copy, wiped after 30 s).

import { lengthFor, strongPassword } from "../app/src/vault/strongPassword";
import type { Match, PopupReply, PopupState, ToBackground } from "./messages";

/**
 * Ask the background. Never throws: a frame or popup left open while the
 * extension is reloaded is orphaned, and every call then fails ("Extension
 * context invalidated") — it answers null and the frame just goes quiet.
 */
const send = <T>(m: ToBackground): Promise<T | null> => {
  try {
    return chrome.runtime.sendMessage<T>(m).catch(() => null);
  } catch {
    return Promise.resolve(null);
  }
};

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const STATES = ["loading", "none", "locked", "confirm", "open"] as const;
type View = (typeof STATES)[number];

let state: PopupState | null = null;
/** What to do once "confirm it's you" is done. */
let afterConfirm: (() => Promise<void>) | null = null;

function show(view: View) {
  for (const s of STATES) $(s).hidden = s !== view;
  $("lock").hidden = view !== "open" && view !== "confirm";
  // One main button per screen: Unlock / Confirm when asked for, else Open full vault.
  $("open-vault").className = view === "open" || view === "none" || view === "loading" ? "primary wide" : "wide";
  if (view === "locked") setTimeout(() => $("unlock-pw").focus(), 0);
  if (view === "confirm") setTimeout(() => $("confirm-pw").focus(), 0);
  if (view === "open") setTimeout(() => $("search").focus(), 0);
}

let toastTimer: ReturnType<typeof setTimeout> | null = null;
function toast(text: string) {
  const t = $("toast");
  t.textContent = text;
  t.hidden = false;
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (t.hidden = true), 3500);
}

function fail(id: string, text: string | null) {
  const e = $(id);
  e.textContent = text ?? "";
  e.hidden = !text;
}

// ------------------------------------------------------------------ the picture

async function load() {
  const s = await send<PopupState>({ t: "popup:state" });
  state = s;
  if (!s || s.vault === "starting") {
    $("who").textContent = "";
    $("loading").querySelector("p")!.textContent = s ? "Your vault is starting. Try again in a moment, or open it." : "Couldn't reach SNS Vault.";
    show("loading");
  } else if (s.vault === "none") {
    $("who").textContent = "";
    show("none");
  } else if (s.vault === "locked") {
    $("who").textContent = "";
    show("locked");
  } else {
    $("who").textContent = `${s.email ?? "Your vault"} · open`;
    renderHere(s);
    show("open");
  }
  renderWaiting(s);
  renderNever(s);
}

function renderNever(s: PopupState | null) {
  $("never-here").hidden = !s || s.vault !== "open" || !s.tab || !s.neverHere;
  const n = s?.neverCount ?? 0;
  $("never-all").hidden = n === 0;
  $("never-count").textContent = `Never asks to save on ${n} site${n === 1 ? "" : "s"}.`;
}

function loginRow(m: Match, canFill: boolean): HTMLLIElement {
  const li = document.createElement("li");
  const text = document.createElement("span");
  text.className = "who-line";
  const title = document.createElement("strong");
  title.textContent = m.title || "(no name)";
  const user = document.createElement("small");
  user.textContent = m.guarded ? `${m.username || "(no username)"} · open it in the vault` : m.username || "(no username)";
  text.append(title, user);
  li.appendChild(text);
  if (m.guarded) return li;
  if (canFill) {
    const fill = document.createElement("button");
    fill.type = "button";
    fill.className = "primary";
    fill.textContent = "Fill";
    fill.addEventListener("click", () => void act(() => fillLogin(m)));
    li.appendChild(fill);
  }
  const copy = document.createElement("button");
  copy.type = "button";
  copy.className = "icon";
  copy.setAttribute("aria-label", `Copy the password for ${m.title || "this login"}`);
  copy.title = "Copy password";
  copy.innerHTML =
    '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/></svg>';
  copy.addEventListener("click", () => void act(() => copyPassword(m)));
  li.appendChild(copy);
  return li;
}

function renderHere(s: PopupState) {
  const list = $("here-list");
  list.replaceChildren();
  const empty = $("here-empty");
  if (!s.tab) {
    $("here-label").textContent = "";
    empty.textContent = "Open a website to see its logins here.";
    empty.hidden = false;
    $("add-open").hidden = true;
    return;
  }
  $("add-open").hidden = false;
  $("here-label").textContent = `FOR THIS SITE · ${s.tab.site}`;
  for (const m of s.matches) list.appendChild(loginRow(m, true));
  empty.textContent = s.matches.length ? "" : `No saved login for ${s.tab.site} yet.`;
  empty.hidden = s.matches.length > 0;
}

function renderWaiting(s: PopupState | null) {
  const w = $("waiting");
  w.hidden = !s || s.waiting === 0;
  if (s && s.waiting > 0) {
    w.textContent = `${s.waiting} login${s.waiting === 1 ? " is" : "s are"} waiting to be saved — ${s.vault === "open" ? "open the page again to answer." : "unlock to finish."}`;
  }
  const box = $("made");
  box.replaceChildren();
  box.hidden = !s || s.made.length === 0;
  if (!s || s.made.length === 0) return;
  const title = document.createElement("p");
  title.className = "label";
  title.textContent = "MADE FOR NEW ACCOUNTS, NOT SAVED YET";
  box.appendChild(title);
  for (const m of s.made) {
    const row = document.createElement("div");
    row.className = "made-row";
    const site = document.createElement("strong");
    site.textContent = m.site;
    const save = document.createElement("button");
    save.type = "button";
    save.className = "primary";
    save.textContent = "Save to vault";
    save.addEventListener("click", () => void send({ t: "popup:save-made", tabId: m.tabId }).then(() => window.close()));
    row.append(site, save);
    box.appendChild(row);
  }
}

// ------------------------------------------------------------------ actions

/** Run an action; on "confirm it's you", ask for the main password and run it again. */
async function act(run: () => Promise<PopupReply | null>) {
  const r = await run();
  if (!r) return toast("Couldn't reach your vault.");
  if (r.ok) return;
  if ("confirm" in r) {
    afterConfirm = async () => {
      show("open");
      await act(run);
    };
    fail("confirm-error", null);
    show("confirm");
    return;
  }
  if ("locked" in r) return void load();
  toast(r.error);
}

async function fillLogin(m: Match): Promise<PopupReply | null> {
  if (!state?.tab) return { ok: false, error: "Open the website first." };
  const r = await send<PopupReply>({ t: "popup:fill", tabId: state.tab.id, id: m.id });
  if (r?.ok) window.close();
  return r;
}

async function copyPassword(m: Match): Promise<PopupReply | null> {
  const r = await send<PopupReply>({ t: "popup:copy", id: m.id });
  if (r?.ok) toast("Password copied. It is wiped from the clipboard in 30 seconds.");
  return r;
}

$("unlock-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const input = $<HTMLInputElement>("unlock-pw");
  const passphrase = input.value;
  if (!passphrase) return;
  input.value = "";
  const go = $<HTMLButtonElement>("unlock-go");
  go.disabled = input.disabled = true;
  go.textContent = "Opening…";
  fail("unlock-error", null);
  const r = await send<PopupReply>({ t: "popup:unlock", passphrase });
  go.disabled = input.disabled = false;
  go.textContent = "Unlock";
  if (r?.ok) return void load();
  fail("unlock-error", !r ? "Couldn't reach your vault." : "error" in r ? r.error : "Your vault didn't answer. Open it instead.");
  input.focus();
});

$("confirm-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const input = $<HTMLInputElement>("confirm-pw");
  const passphrase = input.value;
  if (!passphrase) return;
  input.value = "";
  const go = $<HTMLButtonElement>("confirm-go");
  go.disabled = input.disabled = true;
  const r = await send<PopupReply>({ t: "popup:confirm", passphrase });
  go.disabled = input.disabled = false;
  if (r?.ok) {
    const next = afterConfirm;
    afterConfirm = null;
    show("open");
    if (next) await next();
    return;
  }
  fail("confirm-error", !r ? "Couldn't reach your vault." : "error" in r ? r.error : "Your vault is locked.");
  input.focus();
});
$("confirm-cancel").addEventListener("click", () => {
  afterConfirm = null;
  show("open");
});

$("lock").addEventListener("click", async () => {
  await send({ t: "popup:lock" });
  await load();
});

// Search the whole vault: titles and usernames, as you type.
let searchSeq = 0;
$<HTMLInputElement>("search").addEventListener("input", async (e) => {
  const query = (e.target as HTMLInputElement).value.trim();
  const seq = ++searchSeq;
  const results = $("results");
  const here = $("here");
  if (!query) {
    results.hidden = true;
    here.hidden = false;
    return;
  }
  const found = (await send<Match[]>({ t: "popup:search", query })) ?? [];
  if (seq !== searchSeq) return; // a newer search is on its way
  const list = $("results-list");
  list.replaceChildren();
  // Fill only where the login belongs to the open site; Copy works for any.
  const fillable = new Set(state?.matches.map((m) => m.id));
  for (const m of found) list.appendChild(loginRow(m, fillable.has(m.id)));
  if (!found.length) {
    const li = document.createElement("li");
    li.className = "none";
    li.textContent = "Nothing found.";
    list.appendChild(li);
  }
  results.hidden = false;
  here.hidden = true;
});

// + Save a new login, for the site in the active tab.
$("add-open").addEventListener("click", () => {
  $("add-form").hidden = false;
  $("add-open").hidden = true;
  $("add-user").focus();
});
$("add-cancel").addEventListener("click", () => {
  $("add-form").hidden = true;
  $("add-open").hidden = false;
});
$("add-make").addEventListener("click", () => {
  $<HTMLInputElement>("add-pw").value = strongPassword(lengthFor(0));
});
$("add-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const username = $<HTMLInputElement>("add-user").value.trim();
  const password = $<HTMLInputElement>("add-pw").value;
  if (!password) return fail("add-error", "Type a password, or make a strong one.");
  if (!state?.tab) return fail("add-error", "Open the website first.");
  fail("add-error", null);
  const r = await send<PopupReply>({ t: "popup:add", tabId: state.tab.id, username, password });
  if (r?.ok) {
    $<HTMLFormElement>("add-form").reset();
    $("add-form").hidden = true;
    toast(`Saved for ${state.tab.site}.`);
    await load();
  } else fail("add-error", !r ? "Couldn't reach your vault." : "error" in r ? r.error : "Unlock your vault first.");
});

// Make a strong password: shown here, copied on request. It is not saved anywhere.
function makeOne() {
  $("gen-pw").textContent = strongPassword(lengthFor(0));
}
$("gen-open").addEventListener("click", () => {
  makeOne();
  $("gen").hidden = false;
  $("gen-open").hidden = true;
});
$("gen-again").addEventListener("click", makeOne);
$("gen-copy").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText($("gen-pw").textContent ?? "");
    toast("Copied. Save it with the login once you've used it.");
  } catch {
    toast("Couldn't copy — select it and copy by hand.");
  }
});

$("never-undo").addEventListener("click", async () => {
  if (!state?.tab) return;
  await send({ t: "popup:never-undo", tabId: state.tab.id });
  toast(`SNS Vault will ask to save logins on ${state.tab.site} again.`);
  await load();
});
$("never-clear").addEventListener("click", async () => {
  const b = $<HTMLButtonElement>("never-clear");
  // Two taps: the first asks, the second clears.
  if (b.dataset.sure !== "1") {
    b.dataset.sure = "1";
    b.textContent = "Tap again to clear";
    setTimeout(() => {
      b.dataset.sure = "";
      b.textContent = "Clear all";
    }, 4000);
    return;
  }
  b.dataset.sure = "";
  b.textContent = "Clear all";
  await send({ t: "popup:never-clear" });
  toast("SNS Vault will ask to save logins on every site again.");
  await load();
});

$("open-vault").addEventListener("click", () => {
  void send({ t: "popup:open-vault" }).then(() => window.close());
});

void load();
