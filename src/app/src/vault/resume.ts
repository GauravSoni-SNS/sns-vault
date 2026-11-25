// Website: reopen the vault after a page refresh, without the passphrase
// (owner decision 2026-10-13). Closing the tab still ends it.
//
// The tab keeps a random 32-byte key in its own sessionStorage — which survives
// a refresh and is discarded when the tab closes — and the vault worker keeps
// the vault key sealed under it (core: seal_resume, AAD tag 0x0F). Either half
// alone opens nothing. Any real lock (button, timer, hidden tab) removes the
// sealed half and this key.
//
// What this concedes: script running in this page while the tab is open could
// read both halves — the same exposure the open vault in this page already has.
// The extension does not use this: its vault keeps running in the background.

import { call } from "./client";
import { inExtension } from "./extension-bridge";
import type { UnlockInfo } from "./protocol";

const KEY = "sns_vault.tab_resume.v2";
/** When this page last went away (a refresh, or the tab closing). */
const LEFT_AT = "sns_vault.tab_left_at";
/** A refresh comes back within seconds; anything later is not a refresh. */
const REFRESH_WINDOW_MS = 2 * 60 * 1000;

const toHex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const fromHex = (h: string) => Uint8Array.from(h.match(/.{2}/g) ?? [], (x) => parseInt(x, 16));

/** After unlocking or creating the vault: let this tab reopen it after a refresh. */
export async function armForThisTab(): Promise<void> {
  if (inExtension) return;
  const key = crypto.getRandomValues(new Uint8Array(32));
  const slot = toHex(crypto.getRandomValues(new Uint8Array(16)));
  try {
    sessionStorage.setItem(KEY, `${slot}:${toHex(key)}`);
  } catch {
    return; // no tab storage (private mode, blocked): a refresh will ask for the password
  }
  const forWorker = key.slice();
  key.fill(0);
  await call("armResume", { tabKey: forWorker, slot }, [forWorker.buffer]).catch(() => forgetThisTab());
}

/** On load: reopen the vault if this tab still holds its key. Null otherwise. */
export async function resumeThisTab(): Promise<UnlockInfo | null> {
  if (inExtension) return null;
  let stored: string | null = null;
  let leftAt = 0;
  try {
    stored = sessionStorage.getItem(KEY);
    leftAt = Number(sessionStorage.getItem(LEFT_AT) ?? 0);
  } catch {
    return null;
  }
  // Only a refresh of this same tab, moments after it went away. sessionStorage
  // also comes back with "Reopen closed tab", "Duplicate tab" and a browser
  // restoring its last session — none of those may open the vault without the
  // password (found 2026-10-15).
  const nav = performance.getEntriesByType("navigation")[0] as PerformanceNavigationTiming | undefined;
  if (nav?.type !== "reload" || !leftAt || Date.now() - leftAt > REFRESH_WINDOW_MS) {
    forgetThisTab();
    return null;
  }
  const [slot, hex] = stored?.split(":") ?? [];
  if (!slot || !hex || hex.length !== 64) return null;
  const key = fromHex(hex);
  const info = await call("resumeTab", { tabKey: key, slot }, [key.buffer]).catch(() => null);
  forgetThisTab(); // used once; App arms a fresh key and slot when it reopens
  return info;
}

/** The page is going away (refresh or close): remember when, for resumeThisTab. */
export function noteLeaving(): void {
  if (inExtension) return;
  try {
    sessionStorage.setItem(LEFT_AT, String(Date.now()));
  } catch {
    /* no tab storage */
  }
}

/** The vault locked for real: this tab can no longer reopen it without the password. */
export function forgetThisTab(): void {
  try {
    sessionStorage.removeItem(KEY);
  } catch {
    /* nothing stored */
  }
}
