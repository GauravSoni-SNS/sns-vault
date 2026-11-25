// The extension's background service worker: the go-between.
//
// It never decrypts anything and never holds a vault key. It keeps a caught
// login for at most two minutes in chrome.storage.session (memory only, never
// written to disk), asks the vault page what to do with it, and relays the
// person's answer (SAVE_AND_FILL_PLAN.md §4.3).
//
// The vault itself — keys, items, the WebAssembly core — lives in the SNS
// Vault app running in an extension tab, exactly as on the web.

import { neverKey, siteOf } from "../app/src/vault/logins";
import { lengthFor, strongPassword } from "../app/src/vault/strongPassword";
import {
  type Answer,
  type Captured,
  type ConfirmWait,
  type FillToBackground,
  type FillView,
  MADE_TTL_MS,
  type Made,
  PENDING_TTL_MS,
  type Pending,
  type PopupReply,
  type PopupState,
  type PromptView,
  type ToBackground,
  type ToVault,
  type ToVaultPage,
  VAULT_PAGE,
  type VaultReply,
} from "./messages";

// Content scripts must not be able to read the session store; only extension pages and this worker.
void chrome.storage.session.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" });

const key = (tabId: number) => `pending:${tabId}`;

async function getPending(tabId: number): Promise<Pending | null> {
  const p = (await chrome.storage.session.get(key(tabId)))[key(tabId)] as Pending | undefined;
  if (!p) return null;
  if (Date.now() - p.at > PENDING_TTL_MS) {
    await chrome.storage.session.remove(key(tabId));
    return null;
  }
  return p;
}

const putPending = (p: Pending) => chrome.storage.session.set({ [key(p.tabId)]: p });
const dropPending = (tabId: number) => chrome.storage.session.remove(key(tabId));

async function allPending(): Promise<Pending[]> {
  const all = await chrome.storage.session.get(null);
  const out: Pending[] = [];
  for (const [k, v] of Object.entries(all)) {
    if (!k.startsWith("pending:")) continue;
    const p = v as Pending;
    if (Date.now() - p.at > PENDING_TTL_MS) await chrome.storage.session.remove(k);
    else out.push(p);
  }
  return out;
}

// ------------------------------------------------------------ "never ask" list

/** A per-device secret for the never-ask hashes, made once with the browser's CSPRNG. */
async function deviceSecret(): Promise<Uint8Array<ArrayBuffer>> {
  const got = (await chrome.storage.local.get("neverSecret")).neverSecret as number[] | undefined;
  if (got) return new Uint8Array(got);
  const fresh = crypto.getRandomValues(new Uint8Array(32));
  await chrome.storage.local.set({ neverSecret: Array.from(fresh) });
  return fresh;
}

async function isNever(url: string): Promise<boolean> {
  const site = siteOf(url)?.site;
  if (!site) return false;
  const list = ((await chrome.storage.local.get("never")).never as string[] | undefined) ?? [];
  return list.includes(await neverKey(site, await deviceSecret()));
}

async function addNever(url: string) {
  const site = siteOf(url)?.site;
  if (!site) return;
  const list = ((await chrome.storage.local.get("never")).never as string[] | undefined) ?? [];
  const k = await neverKey(site, await deviceSecret());
  if (!list.includes(k)) await chrome.storage.local.set({ never: [...list, k] });
}

/** "Ask again here": take one site off the never-ask list. */
async function removeNever(url: string) {
  const site = siteOf(url)?.site;
  if (!site) return;
  const list = ((await chrome.storage.local.get("never")).never as string[] | undefined) ?? [];
  const k = await neverKey(site, await deviceSecret());
  await chrome.storage.local.set({ never: list.filter((x) => x !== k) });
}

async function neverCount(): Promise<number> {
  return (((await chrome.storage.local.get("never")).never as string[] | undefined) ?? []).length;
}

// ------------------------------------------------------------ the vault's background page

const KEEPALIVE_PAGE = "vault/keepalive.html";
let keepaliveReady: Promise<void> | null = null;

/**
 * The hidden page that keeps the shared vault worker running (app/keepalive.html):
 * the open vault survives its tab being refreshed or closed, and save/fill
 * questions are answered even with no vault tab open. Created once, on demand.
 */
function ensureKeepalive(): Promise<void> {
  keepaliveReady ??= (async () => {
    const url = chrome.runtime.getURL(KEEPALIVE_PAGE);
    const open = await chrome.runtime.getContexts({ contextTypes: ["OFFSCREEN_DOCUMENT"], documentUrls: [url] }).catch(() => []);
    if (open.length > 0) return;
    await chrome.offscreen
      .createDocument({
        url: KEEPALIVE_PAGE,
        reasons: ["WORKERS", "CLIPBOARD"],
        justification: "Keeps your open SNS Vault running while its tab is refreshed or closed, and copies a password you ask for (wiped after 30 seconds).",
      })
      .catch(() => undefined); // already open (a race with another call)
  })().finally(() => {
    keepaliveReady = null;
  });
  return keepaliveReady;
}

void ensureKeepalive();

// ------------------------------------------------------------ talking to the vault

/** Ask the vault (through its background page). A locked or unopened vault counts as locked. */
async function askVault(m: ToVault, waitMs = VAULT_ANSWER_MS): Promise<VaultReply> {
  const locked: VaultReply = { ok: false, locked: true };
  // A vault page that never answers (still starting, or failed to start) must
  // not swallow the question: treat it as locked, so the card still appears.
  const late = new Promise<VaultReply>((done) => setTimeout(() => done(locked), waitMs));
  const asked = (async () => {
    await ensureKeepalive();
    try {
      const r = await chrome.runtime.sendMessage<VaultReply | undefined>(m);
      return r ?? locked;
    } catch {
      return locked;
    }
  })();
  return Promise.race([asked, late]);
}

const VAULT_ANSWER_MS = 4_000;
/** Unlocking runs the slow password check on purpose (and may ask the server): give it time. */
const VAULT_UNLOCK_MS = 60_000;

async function openVault() {
  const url = chrome.runtime.getURL(VAULT_PAGE);
  const [tab] = await chrome.tabs.query({ url: `${url}*` });
  if (tab?.id !== undefined) {
    await chrome.tabs.update(tab.id, { active: true });
    if (tab.windowId !== undefined) await chrome.windows.update(tab.windowId, { focused: true });
  } else {
    await chrome.tabs.create({ url, active: true });
  }
}

const show = (tabId: number) => chrome.tabs.sendMessage(tabId, { t: "prompt:show" }).catch(() => undefined);
const hide = (tabId: number) => chrome.tabs.sendMessage(tabId, { t: "prompt:hide" }).catch(() => undefined);

// ------------------------------------------------------------ the flow

async function onCaptured(tabId: number, login: Captured) {
  if (!siteOf(login.url) || !login.password) return;
  if (await isNever(login.url)) return;
  const r = await askVault({ t: "vault:decide", url: login.url, username: login.username, password: login.password });
  let decision: Pending["decision"] = null;
  if (r.ok) {
    decision = r.decision ?? null;
    if (!decision || decision.kind === "none") return;
  } else if (!r.locked) {
    return;
  }
  await putPending({ tabId, login, decision, at: Date.now() });
  await show(tabId);
}

function viewOf(p: Pending): PromptView {
  const site = siteOf(p.login.url)?.site ?? "";
  const base = { site, username: p.login.username, passwordLength: [...p.login.password].length };
  if (p.result) return { ...base, kind: p.result.kind, message: p.result.message };
  if (p.answer === "save") return { ...base, kind: "locked", message: "Open your vault to finish saving." };
  if (!p.decision) return { ...base, kind: "locked" };
  return { ...base, kind: p.decision.kind === "update" ? "update" : "save" };
}

async function save(p: Pending): Promise<VaultReply> {
  const updateId = p.decision?.kind === "update" ? p.decision.id : undefined;
  return askVault({ t: "vault:save", url: p.login.url, username: p.login.username, password: p.login.password, updateId });
}

// ------------------------------------------------------------ strong passwords for sign-up forms

const madeKey = (tabId: number) => `made:${tabId}`;

async function getMade(tabId: number): Promise<Made | null> {
  const m = (await chrome.storage.session.get(madeKey(tabId)))[madeKey(tabId)] as Made | undefined;
  if (!m) return null;
  if (Date.now() - m.at > MADE_TTL_MS) {
    await chrome.storage.session.remove(madeKey(tabId));
    return null;
  }
  return m;
}

async function allMade(): Promise<Made[]> {
  const all = await chrome.storage.session.get(null);
  return Object.entries(all)
    .filter(([k, v]) => k.startsWith("made:") && Date.now() - (v as Made).at <= MADE_TTL_MS)
    .map(([, v]) => v as Made);
}

/** Offer a strong password under a new-password field. It is kept until saved, at most 30 minutes. */
async function onGenFocus(tabId: number, url: string, maxLength: number) {
  const site = siteOf(url)?.site;
  if (!site) return;
  const existing = await getMade(tabId);
  const password = existing && existing.url === url ? existing.password : strongPassword(lengthFor(maxLength));
  await chrome.storage.session.set({ [madeKey(tabId)]: { tabId, url, password, at: existing?.at ?? Date.now() } satisfies Made });
  await putFill(tabId, url, { kind: "suggest", site, password });
  await showFill(tabId);
}

async function onGenUse(tabId: number) {
  const m = await getMade(tabId);
  if (!m) return;
  await hideFill(tabId);
  await chrome.tabs.sendMessage(tabId, { t: "gen:apply", password: m.password }).catch(() => undefined);
}

/** A made password the person forgot to save: save it now (opening the vault if needed). */
async function saveMade(tabId: number) {
  const m = await getMade(tabId);
  if (!m) return;
  await putPending({ tabId, login: { url: m.url, username: "", password: m.password, signup: true }, decision: null, answer: "save", at: Date.now() });
  await openVault();
}

async function forgetMade(tabId: number, password: string) {
  const m = await getMade(tabId);
  if (m && m.password === password) await chrome.storage.session.remove(madeKey(tabId));
}

async function onAnswer(tabId: number, answer: Answer) {
  const p = await getPending(tabId);
  if (!p) return hide(tabId);
  if (answer === "not-now") {
    await dropPending(tabId);
    return hide(tabId);
  }
  if (answer === "never") {
    await addNever(p.login.url);
    await dropPending(tabId);
    return hide(tabId);
  }
  // Save: straight away if the vault is open; otherwise open it, and save once it is unlocked.
  if (p.decision) {
    const r = await save(p);
    if (r.ok) {
      await putPending({ ...p, result: { kind: "saved" }, at: Date.now() });
      await forgetMade(tabId, p.login.password);
      return;
    }
    if (!r.locked) {
      await putPending({ ...p, result: { kind: "error", message: r.error }, at: Date.now() });
      return;
    }
  }
  await putPending({ ...p, decision: null, answer: "save", at: Date.now() });
  await openVault();
}

// ------------------------------------------------------------ filling (SAVE_AND_FILL_PLAN.md §4.5)

const fillKey = (tabId: number) => `fill:${tabId}`;

async function getFill(tabId: number): Promise<{ url: string; view: FillView } | null> {
  return ((await chrome.storage.session.get(fillKey(tabId)))[fillKey(tabId)] as { url: string; view: FillView } | undefined) ?? null;
}
const putFill = (tabId: number, url: string, view: FillView) => chrome.storage.session.set({ [fillKey(tabId)]: { url, view } });
const showFill = (tabId: number) => chrome.tabs.sendMessage(tabId, { t: "fill:show" }).catch(() => undefined);
const hideFill = (tabId: number) => chrome.tabs.sendMessage(tabId, { t: "fill:hide" }).catch(() => undefined);

async function onFillFocus(tabId: number, url: string) {
  const site = siteOf(url)?.site;
  if (!site) return;
  const r = await askVault({ t: "vault:matches", url });
  let view: FillView | null = null;
  if (!r.ok) view = r.locked ? { kind: "locked", site } : null;
  else if (r.lookalike) view = { kind: "lookalike", site, imitates: r.lookalike };
  // No saved login yet still shows the card: it offers "+ Add a login".
  else view = { kind: "matches", site, matches: (r.matches ?? []).slice(0, 6) };
  if (!view) return hideFill(tabId);
  await putFill(tabId, url, view);
  await showFill(tabId);
}

/**
 * Put a login into a tab — only if the tab is still on the site the password
 * was released for. A fill can wait (a "confirm it's you", a slow vault) while
 * the tab moves on to another site; the password must not follow it there
 * (found 2026-10-15). The page script checks its own address again.
 */
async function sendFill(tabId: number, forUrl: string, username: string, password: string): Promise<boolean> {
  const site = siteOf(forUrl)?.site;
  const tab = await chrome.tabs.get(tabId).catch(() => null);
  if (!site || !tab?.url || siteOf(tab.url)?.site !== site) return false;
  return chrome.tabs
    .sendMessage<boolean>(tabId, { t: "fill:apply", username, password, site })
    .then((applied) => applied !== false, () => false);
}

async function onFillChoose(tabId: number, id: string) {
  const f = await getFill(tabId);
  if (!f || f.view.kind !== "matches" || !f.view.matches.some((x) => x.id === id)) return;
  const site = f.view.site;
  const r = await askVault({ t: "vault:fill", id, url: f.url });
  if (r.ok && r.password !== undefined) {
    await hideFill(tabId);
    await sendFill(tabId, f.url, r.username ?? "", r.password);
    return;
  }
  if (!r.ok && r.locked) {
    await putFill(tabId, f.url, { kind: "locked", site });
    return openVault();
  }
  if (!r.ok && r.confirm) {
    await putFill(tabId, f.url, { kind: "confirm", site });
    // Remember what was asked: the card asks for the main password right here
    // (or, if the person prefers, the vault tab does), and the login is filled
    // in straight after either way.
    await chrome.storage.session.set({ [CONFIRM_KEY]: { tabId, id, url: f.url, site, at: Date.now() } satisfies ConfirmWait });
    return;
  }
  await putFill(tabId, f.url, { kind: "error", site, message: !r.ok ? r.error : "Couldn't fill it." });
}

// ------------------------------------------------------------ the main password, typed in the card

// The card is an extension page in a frame: the website cannot read what is
// typed there. The password passes through here to the vault page and is not
// kept anywhere: not in storage, not in a variable after the call.

/** Unlock from the card, then show this site's logins. Returns an error to show, or null. */
async function onFillUnlock(tabId: number, passphrase: string): Promise<string | null> {
  const f = await getFill(tabId);
  if (!f) return null;
  const r = await askVault({ t: "vault:unlock", passphrase }, VAULT_UNLOCK_MS);
  if (!r.ok) return r.locked ? "Your vault didn't answer. Open it instead." : r.error;
  await onFillFocus(tabId, f.url);
  return null;
}

/** "Confirm it's you" from the card, then fill the login that was waiting. */
async function onFillConfirm(tabId: number, passphrase: string): Promise<string | null> {
  const r = await askVault({ t: "vault:confirm", passphrase }, VAULT_UNLOCK_MS);
  if (!r.ok) return r.locked ? "Your vault is locked. Open it instead." : r.error;
  const c = await getConfirmWait();
  if (c && c.tabId === tabId) await onConfirmDone(true);
  else await hideFill(tabId);
  return null;
}

/** "+ Add a login" from the card: save it, then put it into the site's fields. */
async function onFillAdd(tabId: number, username: string, password: string): Promise<string | null> {
  const f = await getFill(tabId);
  if (!f || !password) return null;
  const r = await askVault({ t: "vault:save", url: f.url, username, password });
  if (!r.ok) return r.locked ? "Your vault is locked. Unlock it first." : r.error;
  await hideFill(tabId);
  await sendFill(tabId, f.url, username, password);
  return null;
}

// ------------------------------------------------------------ "confirm it's you" before filling

const CONFIRM_KEY = "confirm";

async function getConfirmWait(): Promise<ConfirmWait | null> {
  const c = (await chrome.storage.session.get(CONFIRM_KEY))[CONFIRM_KEY] as ConfirmWait | undefined;
  if (!c) return null;
  if (Date.now() - c.at > PENDING_TTL_MS) {
    await chrome.storage.session.remove(CONFIRM_KEY);
    return null;
  }
  return c;
}

/** The person confirmed in the vault: fill the waiting login in and take them back to the site. */
async function onConfirmDone(ok: boolean) {
  const c = await getConfirmWait();
  await chrome.storage.session.remove(CONFIRM_KEY);
  if (!c) return;
  if (!ok) return hideFill(c.tabId);
  const r = await askVault({ t: "vault:fill", id: c.id, url: c.url });
  if (r.ok && r.password !== undefined) {
    await hideFill(c.tabId);
    if (!(await sendFill(c.tabId, c.url, r.username ?? "", r.password))) return;
    const tab = await chrome.tabs.update(c.tabId, { active: true }).catch(() => undefined);
    if (tab?.windowId !== undefined) await chrome.windows.update(tab.windowId, { focused: true }).catch(() => undefined);
    return;
  }
  await putFill(c.tabId, c.url, { kind: "error", site: c.site, message: "Couldn't fill it. Tap the field to try again." });
}

// ------------------------------------------------------------ the toolbar popup

async function activeTab(): Promise<{ id: number; url: string; site: string } | null> {
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  const site = tab?.url ? siteOf(tab.url)?.site : undefined;
  return tab?.id !== undefined && tab.url && site ? { id: tab.id, url: tab.url, site } : null;
}

async function popupState(): Promise<PopupState> {
  const tab = await activeTab();
  const made = (await allMade()).sort((a, b) => b.at - a.at).map((x) => ({ tabId: x.tabId, site: siteOf(x.url)?.site ?? "" }));
  const base = {
    tab: tab && { id: tab.id, site: tab.site },
    waiting: (await allPending()).length,
    made,
    matches: [],
    // The list holds keyed hashes, not names: it can say "this site" and "how many", never which.
    neverHere: tab ? await isNever(tab.url) : false,
    neverCount: await neverCount(),
  };
  const r = await askVault({ t: "vault:status" });
  if (!r.ok || !r.state) return { ...base, vault: "starting", email: null };
  const s = r.state;
  if (!s.unlocked) return { ...base, vault: s.exists || s.remoteAvailable ? "locked" : "none", email: null };
  let matches: PopupState["matches"] = [];
  if (tab) {
    const m = await askVault({ t: "vault:matches", url: tab.url });
    if (m.ok) matches = (m.matches ?? []).slice(0, 6);
  }
  return { ...base, vault: "open", email: s.email, matches };
}

const toPopup = (r: VaultReply): PopupReply =>
  r.ok ? { ok: true } : r.locked ? { ok: false, locked: true } : r.confirm ? { ok: false, confirm: true } : { ok: false, error: r.error };

/** Fill a login into a tab from the popup. The tab's own address decides the site, as for the card. */
async function popupFill(tabId: number, id: string): Promise<PopupReply> {
  const tab = await chrome.tabs.get(tabId).catch(() => null);
  if (!tab?.url) return { ok: false, error: "That tab is gone." };
  const r = await askVault({ t: "vault:fill", id, url: tab.url });
  if (r.ok && r.password !== undefined) {
    const sent = await sendFill(tabId, tab.url, r.username ?? "", r.password);
    return sent ? { ok: true } : { ok: false, error: "The page changed. Reload it, then try again." };
  }
  return toPopup(r);
}

async function popupAdd(tabId: number, username: string, password: string): Promise<PopupReply> {
  const tab = await chrome.tabs.get(tabId).catch(() => null);
  if (!tab?.url || !siteOf(tab.url)) return { ok: false, error: "Open the website first." };
  return toPopup(await askVault({ t: "vault:save", url: tab.url, username, password }));
}

chrome.runtime.onMessage.addListener((m: ToBackground | FillToBackground, sender, reply) => {
  const tabId = sender.tab?.id;
  const fromExtension = sender.id === chrome.runtime.id && (sender.url ?? "").startsWith(chrome.runtime.getURL(""));
  (async () => {
    switch (m.t) {
      case "fill:focus":
        // The page address comes from the browser's own record of the tab.
        if (tabId !== undefined && !fromExtension && sender.tab?.url) await onFillFocus(tabId, sender.tab.url);
        return undefined;
      case "fill:get": {
        if (tabId === undefined || !fromExtension) return null;
        return (await getFill(tabId))?.view ?? null;
      }
      case "fill:choose":
        // Only the fill list (an extension frame) may choose — never the web page.
        if (tabId !== undefined && fromExtension) await onFillChoose(tabId, m.id);
        return undefined;
      case "fill:open-vault": {
        if (!fromExtension) return undefined;
        await openVault();
        // A fill waiting for "confirm it's you": the vault tab asks instead of the card.
        const c = await getConfirmWait();
        if (c) await chrome.runtime.sendMessage({ t: "vault:confirm-needed", site: c.site } satisfies ToVaultPage).catch(() => undefined);
        return undefined;
      }
      case "fill:unlock":
        if (tabId === undefined || !fromExtension) return null;
        return onFillUnlock(tabId, m.passphrase);
      case "fill:confirm":
        if (tabId === undefined || !fromExtension) return null;
        return onFillConfirm(tabId, m.passphrase);
      case "fill:add":
        if (tabId === undefined || !fromExtension) return null;
        return onFillAdd(tabId, m.username, m.password);
      case "fill:size":
        if (tabId !== undefined && fromExtension) await chrome.tabs.sendMessage(tabId, { t: "fill:resize", height: m.height }).catch(() => undefined);
        return undefined;
      case "fill:close":
        if (tabId !== undefined) await hideFill(tabId);
        return undefined;
      case "gen:focus":
        if (tabId !== undefined && !fromExtension && sender.tab?.url) await onGenFocus(tabId, sender.tab.url, m.maxLength);
        return undefined;
      case "gen:use":
        // Only the suggestion card (an extension frame) may put the password in.
        if (tabId !== undefined && fromExtension) await onGenUse(tabId);
        return undefined;
      case "popup:save-made":
        if (fromExtension) await saveMade(m.tabId);
        return undefined;
      case "captured":
        // Only a content script in a real tab may report a login.
        if (tabId !== undefined && !fromExtension) await onCaptured(tabId, m.login);
        return undefined;
      case "page:ready":
        if (tabId !== undefined && (await getPending(tabId))) await show(tabId);
        return undefined;
      case "prompt:get": {
        // Asked by the prompt frame (an extension page inside the tab).
        if (tabId === undefined || !fromExtension) return null;
        const p = await getPending(tabId);
        return p ? viewOf(p) : null;
      }
      case "prompt:answer":
        if (tabId !== undefined && fromExtension) await onAnswer(tabId, m.answer);
        return undefined;
      case "vault:pending":
        // The vault page, just unlocked: the logins it was asked to save while locked.
        if (!fromExtension) return [];
        return (await allPending()).filter((p) => p.answer === "save");
      case "vault:handled": {
        if (!fromExtension) return undefined;
        const p = await getPending(m.tabId);
        if (p) await putPending({ ...p, answer: undefined, result: m.ok ? { kind: "saved" } : { kind: "error", message: "Couldn't save it." }, at: Date.now() });
        if (p && m.ok) await forgetMade(m.tabId, p.login.password);
        await show(m.tabId);
        return undefined;
      }
      case "vault:confirm-get":
        if (!fromExtension) return null;
        return (await getConfirmWait())?.site ?? null;
      case "vault:confirm-done":
        if (fromExtension) await onConfirmDone(m.ok);
        return undefined;
      case "popup:state":
        return fromExtension ? popupState() : null;
      case "popup:unlock":
        return fromExtension ? toPopup(await askVault({ t: "vault:unlock", passphrase: m.passphrase }, VAULT_UNLOCK_MS)) : null;
      case "popup:confirm":
        return fromExtension ? toPopup(await askVault({ t: "vault:confirm", passphrase: m.passphrase }, VAULT_UNLOCK_MS)) : null;
      case "popup:lock":
        return fromExtension ? toPopup(await askVault({ t: "vault:lock" })) : null;
      case "popup:search": {
        if (!fromExtension) return null;
        const r = await askVault({ t: "vault:search", query: m.query });
        return r.ok ? (r.matches ?? []) : [];
      }
      case "popup:fill":
        return fromExtension ? popupFill(m.tabId, m.id) : null;
      case "popup:copy":
        return fromExtension ? toPopup(await askVault({ t: "vault:copy", id: m.id })) : null;
      case "popup:add":
        return fromExtension ? popupAdd(m.tabId, m.username, m.password) : null;
      case "popup:never-undo": {
        if (!fromExtension) return null;
        const tab = await chrome.tabs.get(m.tabId).catch(() => null);
        if (tab?.url) await removeNever(tab.url);
        return { ok: true };
      }
      case "popup:never-clear":
        if (!fromExtension) return null;
        await chrome.storage.local.set({ never: [] });
        return { ok: true };
      case "popup:open-vault":
        await openVault();
        return undefined;
      case "popup:status": {
        // Made passwords that were never saved, newest first — sites only, never the passwords.
        const made = (await allMade()).sort((a, b) => b.at - a.at).map((x) => ({ tabId: x.tabId, site: siteOf(x.url)?.site ?? "" }));
        return { waiting: (await allPending()).length, made };
      }
    }
  })().then(reply, () => reply(undefined));
  return true;
});

chrome.tabs.onRemoved.addListener((tabId) => {
  void dropPending(tabId);
  void chrome.storage.session.remove(fillKey(tabId));
  // A made password is kept after its tab closes (until saved or 30 minutes), so it can still be saved from the toolbar.
});
