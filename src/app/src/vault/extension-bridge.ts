// The vault side of the browser extension (SAVE_AND_FILL_PLAN.md §4.2–4.3).
//
// When this app runs inside the SNS Vault extension, the extension's
// background asks it two things about a login caught on a website: what to do
// with it (save / update / nothing), and to save it. Both go to the vault
// worker; passwords are compared and stored there, as for a login typed here.
//
// Outside the extension (the website build) none of this runs.

import { call } from "./client";
import type { SaveDecision } from "./logins";
import { PRESENCE_REQUIRED } from "./protocol";

type Reply =
  | {
      ok: true;
      decision?: SaveDecision;
      id?: string;
      matches?: Array<{ id: string; title: string; username: string; guarded: boolean }>;
      lookalike?: string | null;
      username?: string;
      password?: string;
    }
  | { ok: false; locked: boolean; error?: string; confirm?: boolean };

/** A website asked to fill a login while "confirm it's you" was due: the vault shows a confirm card. */
type ConfirmListener = (site: string) => void;
const confirmListeners = new Set<ConfirmListener>();
export function onFillConfirmNeeded(cb: ConfirmListener): () => void {
  confirmListeners.add(cb);
  return () => confirmListeners.delete(cb);
}

interface Runtime {
  id?: string;
  getURL(path: string): string;
  sendMessage<T = unknown>(m: unknown): Promise<T>;
  onMessage: {
    addListener(cb: (m: any, sender: { id?: string; url?: string; tab?: unknown }, reply: (r?: unknown) => void) => boolean | void): void;
  };
}

const runtime: Runtime | undefined = (globalThis as { chrome?: { runtime?: Runtime } }).chrome?.runtime;

/** True when this page is the vault inside the browser extension. */
export const inExtension = Boolean(runtime?.id) && location.protocol === "chrome-extension:";

function failure(e: unknown): Reply {
  const message = e instanceof Error ? e.message : String(e);
  return /vault is locked/i.test(message) ? { ok: false, locked: true } : { ok: false, locked: false, error: message };
}

let started = false;

/** Answer the extension's background. Call once at start-up. */
export function startExtensionBridge() {
  if (!inExtension || started || !runtime) return;
  started = true;
  runtime.onMessage.addListener((m, sender, reply) => {
    // Only this extension's own background may ask — never a content script in a web page.
    if (sender.id !== runtime.id || sender.tab) return false;
    if (m?.t === "vault:decide") {
      call("loginDecide", { url: m.url, username: m.username, password: m.password }).then(
        (decision) => reply({ ok: true, decision } satisfies Reply),
        (e) => reply(failure(e)),
      );
      return true;
    }
    if (m?.t === "vault:matches") {
      call("loginMatches", { url: m.url }).then(
        (r) => reply({ ok: true, matches: r.matches, lookalike: r.lookalike } satisfies Reply),
        (e) => reply(failure(e)),
      );
      return true;
    }
    if (m?.t === "vault:fill") {
      call("loginFill", { id: m.id, url: m.url }).then(
        (r) => reply({ ok: true, username: r.username, password: r.password } satisfies Reply),
        (e) => {
          if (e instanceof Error && e.message === PRESENCE_REQUIRED) {
            let site = m.url;
            try {
              site = new URL(m.url).hostname;
            } catch {
              /* keep the raw address */
            }
            for (const cb of confirmListeners) cb(site);
            reply({ ok: false, locked: false, error: "confirm", confirm: true } satisfies Reply);
          } else reply(failure(e));
        },
      );
      return true;
    }
    if (m?.t === "vault:save") {
      call("loginSave", { url: m.url, username: m.username, password: m.password, updateId: m.updateId }).then(
        (r) => reply({ ok: true, id: r.id } satisfies Reply),
        (e) => reply(failure(e)),
      );
      return true;
    }
    return false;
  });
}

interface PendingSave {
  tabId: number;
  login: { url: string; username: string; password: string };
}

/**
 * Logins the person pressed Save on while the vault was locked. Called right
 * after unlocking; returns the sites saved, so the vault can say so.
 */
export async function finishPendingSaves(): Promise<string[]> {
  if (!inExtension || !runtime) return [];
  let pending: PendingSave[] = [];
  try {
    pending = (await runtime.sendMessage<PendingSave[]>({ t: "vault:pending" })) ?? [];
  } catch {
    return [];
  }
  const saved: string[] = [];
  for (const p of pending) {
    let ok = false;
    try {
      const d = await call("loginDecide", p.login);
      if (d.kind === "save") await call("loginSave", p.login);
      if (d.kind === "update") await call("loginSave", { ...p.login, updateId: d.id });
      ok = true;
      if (d.kind !== "none") saved.push(new URL(p.login.url).hostname);
    } catch {
      ok = false;
    }
    await runtime.sendMessage({ t: "vault:handled", tabId: p.tabId, ok }).catch(() => undefined);
  }
  return saved;
}
