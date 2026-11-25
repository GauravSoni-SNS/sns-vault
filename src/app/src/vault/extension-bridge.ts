// The vault side of the browser extension (SAVE_AND_FILL_PLAN.md §4.2–4.3).
//
// When this app runs inside the SNS Vault extension, the extension's
// background asks it two things about a login caught on a website: what to do
// with it (save / update / nothing), and to save it. Both go to the vault
// worker; passwords are compared and stored there, as for a login typed here.
//
// Outside the extension (the website build) none of this runs.

import { call, passphraseBytes } from "./client";
import { loadLockPolicy, loadPresencePolicy } from "./settings";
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
      state?: VaultState;
    }
  | { ok: false; locked: boolean; error?: string; confirm?: boolean };

/** What the toolbar popup needs to know about the vault. */
interface VaultState {
  exists: boolean;
  remoteAvailable: boolean;
  unlocked: boolean;
  email: string | null;
}

type MessageListener = (m: any, sender: { id?: string; url?: string; tab?: unknown }, reply: (r?: unknown) => void) => boolean | void;

interface Runtime {
  id?: string;
  getURL(path: string): string;
  sendMessage<T = unknown>(m: unknown): Promise<T>;
  onMessage: {
    addListener(cb: MessageListener): void;
    removeListener(cb: MessageListener): void;
  };
}

const runtime: Runtime | undefined = (globalThis as { chrome?: { runtime?: Runtime } }).chrome?.runtime;

/** True when this page is the vault inside the browser extension. */
export const inExtension = Boolean(runtime?.id) && location.protocol === "chrome-extension:";

function failure(e: unknown): Reply {
  const message = e instanceof Error ? e.message : String(e);
  return /vault is locked/i.test(message) ? { ok: false, locked: true } : { ok: false, locked: false, error: message };
}

/**
 * A website asked to fill a login while "confirm it's you" was due. The
 * question is answered by the hidden background page, but the confirm card has
 * to appear in the vault tab the person sees — so this asks the extension's
 * background, which remembers the waiting fill (also for a tab opening now).
 */
export function onFillConfirmNeeded(cb: (site: string) => void): () => void {
  if (!inExtension || !runtime) return () => undefined;
  const rt = runtime;
  let live = true;
  rt.sendMessage<string | null>({ t: "vault:confirm-get" }).then(
    (site) => live && site && cb(site),
    () => undefined,
  );
  const listener: MessageListener = (m, sender) => {
    if (sender.id !== rt.id || sender.tab) return false;
    if (m?.t === "vault:confirm-needed" && typeof m.site === "string") cb(m.site);
    return false;
  };
  rt.onMessage.addListener(listener);
  return () => {
    live = false;
    rt.onMessage.removeListener(listener);
  };
}

/** Tell the extension the person confirmed (the waiting login is then filled in) or cancelled. */
export function fillConfirmDone(ok: boolean): void {
  if (!inExtension || !runtime) return;
  runtime.sendMessage({ t: "vault:confirm-done", ok }).catch(() => undefined);
}

/** Plain words for the card; anything unusual sends the person to the vault itself. */
function unlockError(e: unknown): string {
  const message = e instanceof Error ? e.message : String(e);
  if (/too many failed attempts|wait \d+s/i.test(message)) return message.replace(/^.*?(wait \d+s)/i, "Too many tries — $1");
  if (/no vault in this browser/i.test(message)) return "Sign in to your vault first: tap Open my vault.";
  if (/passphrase|decrypt|wrong/i.test(message)) return "That's not your main password.";
  return "Couldn't unlock here. Tap Open my vault.";
}

/** How long a copied password stays on the clipboard. */
const CLIPBOARD_MS = 30_000;
let clipboardTimer: ReturnType<typeof setTimeout> | null = null;

/**
 * Put text on the clipboard from this hidden page (it was opened with the
 * CLIPBOARD reason), then clear it after CLIPBOARD_MS — unless something else
 * was copied since, which is left alone.
 */
function copyForAWhile(text: string) {
  const put = (value: string) => {
    const onCopy = (e: ClipboardEvent) => {
      e.clipboardData?.setData("text/plain", value);
      e.preventDefault();
    };
    document.addEventListener("copy", onCopy);
    try {
      document.execCommand("copy");
    } finally {
      document.removeEventListener("copy", onCopy);
    }
  };
  put(text);
  if (clipboardTimer) clearTimeout(clipboardTimer);
  clipboardTimer = setTimeout(async () => {
    clipboardTimer = null;
    let now: string | null = null;
    try {
      now = await navigator.clipboard.readText();
    } catch {
      /* not allowed to read here: clear anyway, it was ours a moment ago */
    }
    if (now === null || now === text) put(" ");
  }, CLIPBOARD_MS);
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
            // The background asks the vault tab to show the confirm card (onFillConfirmNeeded).
            reply({ ok: false, locked: false, error: "confirm", confirm: true } satisfies Reply);
          } else reply(failure(e));
        },
      );
      return true;
    }
    // The main password typed in the extension's fill card (an extension frame
    // the website cannot read). Turned into bytes here and handed to the worker,
    // which wipes them after the check.
    if (m?.t === "vault:unlock" && typeof m.passphrase === "string") {
      const bytes = passphraseBytes(m.passphrase);
      call("unlock", { passphrase: bytes }, [bytes.buffer])
        .then(async () => {
          await call("setLockPolicy", { policy: loadLockPolicy() });
          await call("setPresencePolicy", { policy: loadPresencePolicy() });
          reply({ ok: true } satisfies Reply);
        })
        .catch((e) => reply({ ok: false, locked: false, error: unlockError(e) } satisfies Reply));
      return true;
    }
    if (m?.t === "vault:confirm" && typeof m.passphrase === "string") {
      const bytes = passphraseBytes(m.passphrase);
      call("presenceConfirm", { passphrase: bytes }, [bytes.buffer]).then(
        ({ ok }) => reply(ok ? ({ ok: true } satisfies Reply) : ({ ok: false, locked: false, error: "That's not your main password." } satisfies Reply)),
        (e) => {
          const f = failure(e);
          reply(f.ok === false && f.locked ? f : ({ ok: false, locked: false, error: unlockError(e) } satisfies Reply));
        },
      );
      return true;
    }
    // ---- the toolbar popup
    if (m?.t === "vault:status") {
      (async () => {
        const s = await call("status", undefined);
        const email = s.unlocked ? await call("accountLabel", undefined).catch(() => null) : null;
        return { ok: true, state: { exists: s.exists, remoteAvailable: s.remoteAvailable, unlocked: s.unlocked, email } } satisfies Reply;
      })().then(reply, (e) => reply(failure(e)));
      return true;
    }
    if (m?.t === "vault:lock") {
      call("lock", { reason: "manual" }).then(
        () => reply({ ok: true } satisfies Reply),
        (e) => reply(failure(e)),
      );
      return true;
    }
    if (m?.t === "vault:search" && typeof m.query === "string") {
      // Personal and shared logins together (shared ones carry their shared vault's name).
      call("searchAll", { query: m.query }).then(
        (all) =>
          reply({
            ok: true,
            matches: all.slice(0, 30).map((s) => ({ id: s.id, title: s.title, username: s.username, guarded: s.guarded })),
          } satisfies Reply),
        (e) => reply(failure(e)),
      );
      return true;
    }
    if (m?.t === "vault:copy" && typeof m.id === "string") {
      // The same "confirm it's you" rule as Show in the vault. The password goes
      // straight to the clipboard from here and is wiped from it 30 s later.
      call("reveal", { id: m.id }).then(
        (password) => {
          copyForAWhile(password);
          reply({ ok: true } satisfies Reply);
        },
        (e) =>
          reply(
            e instanceof Error && e.message === PRESENCE_REQUIRED
              ? ({ ok: false, locked: false, error: "confirm", confirm: true } satisfies Reply)
              : failure(e),
          ),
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
