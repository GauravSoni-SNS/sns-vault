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
import {
  type Answer,
  type Captured,
  type FillToBackground,
  type FillView,
  PENDING_TTL_MS,
  type Pending,
  type PromptView,
  type ToBackground,
  type ToVault,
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

// ------------------------------------------------------------ talking to the vault page

/** Ask the vault page. No vault tab open counts the same as locked. */
async function askVault(m: ToVault): Promise<VaultReply> {
  try {
    const r = await chrome.runtime.sendMessage<VaultReply | undefined>(m);
    return r ?? { ok: false, locked: true };
  } catch {
    return { ok: false, locked: true };
  }
}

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
  else if (r.matches && r.matches.length > 0) view = { kind: "matches", site, matches: r.matches.slice(0, 6) };
  if (!view) return hideFill(tabId);
  await putFill(tabId, url, view);
  await showFill(tabId);
}

async function onFillChoose(tabId: number, id: string) {
  const f = await getFill(tabId);
  if (!f || f.view.kind !== "matches" || !f.view.matches.some((x) => x.id === id)) return;
  const site = f.view.site;
  const r = await askVault({ t: "vault:fill", id, url: f.url });
  if (r.ok && r.password !== undefined) {
    await hideFill(tabId);
    await chrome.tabs.sendMessage(tabId, { t: "fill:apply", username: r.username ?? "", password: r.password }).catch(() => undefined);
    return;
  }
  if (!r.ok && r.locked) {
    await putFill(tabId, f.url, { kind: "locked", site });
    return openVault();
  }
  if (!r.ok && r.confirm) {
    await putFill(tabId, f.url, { kind: "confirm", site });
    return openVault();
  }
  await putFill(tabId, f.url, { kind: "error", site, message: !r.ok ? r.error : "Couldn't fill it." });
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
      case "fill:open-vault":
        if (fromExtension) await openVault();
        return undefined;
      case "fill:close":
        if (tabId !== undefined) await hideFill(tabId);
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
        await show(m.tabId);
        return undefined;
      }
      case "popup:open-vault":
        await openVault();
        return undefined;
      case "popup:status":
        return { waiting: (await allPending()).length };
    }
  })().then(reply, () => reply(undefined));
  return true;
});

chrome.tabs.onRemoved.addListener((tabId) => {
  void dropPending(tabId);
  void chrome.storage.session.remove(fillKey(tabId));
});
