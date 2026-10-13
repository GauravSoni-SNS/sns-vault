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

const KEY = "sns_vault.tab_resume.v1";

const toHex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const fromHex = (h: string) => Uint8Array.from(h.match(/.{2}/g) ?? [], (x) => parseInt(x, 16));

/** After unlocking or creating the vault: let this tab reopen it after a refresh. */
export async function armForThisTab(): Promise<void> {
  if (inExtension) return;
  const key = crypto.getRandomValues(new Uint8Array(32));
  try {
    sessionStorage.setItem(KEY, toHex(key));
  } catch {
    return; // no tab storage (private mode, blocked): a refresh will ask for the password
  }
  const forWorker = key.slice();
  key.fill(0);
  await call("armResume", { tabKey: forWorker }, [forWorker.buffer]).catch(() => forgetThisTab());
}

/** On load: reopen the vault if this tab still holds its key. Null otherwise. */
export async function resumeThisTab(): Promise<UnlockInfo | null> {
  if (inExtension) return null;
  let hex: string | null = null;
  try {
    hex = sessionStorage.getItem(KEY);
  } catch {
    return null;
  }
  if (!hex || hex.length !== 64) return null;
  const key = fromHex(hex);
  const info = await call("resumeTab", { tabKey: key }, [key.buffer]).catch(() => null);
  if (!info) forgetThisTab();
  return info;
}

/** The vault locked for real: this tab can no longer reopen it without the password. */
export function forgetThisTab(): void {
  try {
    sessionStorage.removeItem(KEY);
  } catch {
    /* nothing stored */
  }
}
