// Messages between the extension's parts (SAVE_AND_FILL_PLAN.md §4.2–4.3).
//
//   content script (in the web page)  →  background (service worker)
//   prompt frame (extension page)     →  background
//   background                        →  vault page (the SNS Vault app, in an extension tab)
//
// The web page itself never sees any of these: content scripts run in an
// isolated world, and the prompt is an extension page inside a frame.

import type { SaveDecision } from "../app/src/vault/logins";

/** A login caught as it was sent. Lives only in memory (chrome.storage.session), at most 2 minutes. */
export interface Captured {
  url: string;
  username: string;
  password: string;
  /** The form looked like a sign-up (new-password field, or two password fields). */
  signup: boolean;
}

export type PromptKind = "save" | "update" | "locked" | "saved" | "error";

/** What the prompt frame is allowed to know: never the password itself. */
export interface PromptView {
  kind: PromptKind;
  site: string;
  username: string;
  passwordLength: number;
  message?: string;
}

export type Answer = "save" | "not-now" | "never";

export type ToBackground =
  | { t: "captured"; login: Captured }
  | { t: "page:ready" }
  | { t: "prompt:get" }
  | { t: "prompt:answer"; answer: Answer }
  | { t: "vault:pending" }
  | { t: "vault:handled"; tabId: number; ok: boolean; title?: string }
  | { t: "popup:open-vault" }
  | { t: "popup:status" }
  | { t: "popup:save-made"; tabId: number }
  /** The toolbar popup: everything it shows, in one answer. */
  | { t: "popup:state" }
  | { t: "popup:unlock"; passphrase: string }
  | { t: "popup:confirm"; passphrase: string }
  | { t: "popup:lock" }
  | { t: "popup:search"; query: string }
  /** Fill a login into the active tab (the page address is taken from the tab). */
  | { t: "popup:fill"; tabId: number; id: string }
  /** Copy a login's password to the clipboard, wiped again after 30 s. */
  | { t: "popup:copy"; id: string }
  | { t: "popup:add"; tabId: number; username: string; password: string }
  /** Take the site in this tab off the "never ask to save" list. */
  | { t: "popup:never-undo"; tabId: number }
  /** Empty the "never ask to save" list. */
  | { t: "popup:never-clear" }
  /** The vault page asks: is a website waiting for "confirm it's you" before filling? */
  | { t: "vault:confirm-get" }
  /** The vault page: the person confirmed (ok) or cancelled. On ok the waiting login is filled in. */
  | { t: "vault:confirm-done"; ok: boolean };

/** Sent by the background to the vault page when a fill needs "confirm it's you". */
export type ToVaultPage = { t: "vault:confirm-needed"; site: string };

/** A fill waiting for "confirm it's you" in the vault (memory only, at most 2 minutes). */
export interface ConfirmWait {
  tabId: number;
  id: string;
  url: string;
  site: string;
  at: number;
}

export type ToContent = { t: "prompt:show" } | { t: "prompt:hide" };

export type ToVault =
  | { t: "vault:decide"; url: string; username: string; password: string }
  | { t: "vault:save"; url: string; username: string; password: string; updateId?: string }
  | { t: "vault:matches"; url: string }
  | { t: "vault:fill"; id: string; url: string }
  /** Typed in the fill card (an extension frame). Never stored. */
  | { t: "vault:unlock"; passphrase: string }
  | { t: "vault:confirm"; passphrase: string }
  | { t: "vault:status" }
  | { t: "vault:lock" }
  | { t: "vault:search"; query: string }
  | { t: "vault:copy"; id: string };

export interface Match {
  id: string;
  title: string;
  username: string;
  guarded: boolean;
}

export type VaultReply =
  | {
      ok: true;
      decision?: SaveDecision;
      id?: string;
      matches?: Match[];
      lookalike?: string | null;
      username?: string;
      password?: string;
      state?: VaultState;
    }
  | { ok: false; locked: true }
  | { ok: false; locked: false; error: string; confirm?: boolean };

export interface VaultState {
  /** A vault is stored in this browser (signed in here before). */
  exists: boolean;
  /** Signed in to the online copy, vault not downloaded yet. */
  remoteAvailable: boolean;
  unlocked: boolean;
  email: string | null;
}

/** The toolbar popup's whole picture. Titles and usernames only — never a password. */
export interface PopupState {
  /** "none": not signed in in this browser yet; "starting": the vault did not answer. */
  vault: "open" | "locked" | "none" | "starting";
  email: string | null;
  tab: { id: number; site: string } | null;
  matches: Match[];
  waiting: number;
  made: Array<{ tabId: number; site: string }>;
  /** The site in the active tab is on the "never ask to save" list. */
  neverHere: boolean;
  /** How many sites are on it (the list stores hashes, so names can't be shown). */
  neverCount: number;
}

/** A popup action's answer: done, an error to show, or "confirm it's you" first. */
export type PopupReply = { ok: true } | { ok: false; error: string } | { ok: false; confirm: true } | { ok: false; locked: true };

// ------------------------------------------------------------ filling

/** What the fill list may show: titles and usernames, never passwords. */
export type FillView =
  | { kind: "matches"; site: string; matches: Match[] }
  | { kind: "locked"; site: string }
  | { kind: "lookalike"; site: string; imitates: string }
  | { kind: "confirm"; site: string }
  | { kind: "error"; site: string; message: string }
  /** A sign-up form: offer a strong password made right here. */
  | { kind: "suggest"; site: string; password: string };

export type FillToBackground =
  /** A login field got focus. The page address is taken from the tab, not from this message. */
  | { t: "fill:focus" }
  | { t: "fill:get" }
  | { t: "fill:choose"; id: string }
  | { t: "fill:open-vault" }
  | { t: "fill:close" }
  /** A new-password field got focus (sign-up or change-password form). */
  | { t: "gen:focus"; maxLength: number }
  | { t: "gen:use" }
  /** The main password typed in the card: unlock, or "confirm it's you". The reply is an error to show, or null. */
  | { t: "fill:unlock"; passphrase: string }
  | { t: "fill:confirm"; passphrase: string }
  /** "+ Add a login" in the card. The reply is an error to show, or null. */
  | { t: "fill:add"; username: string; password: string }
  /** The card's content height, so the frame fits it. */
  | { t: "fill:size"; height: number };

export type FillToContent =
  | { t: "fill:show" }
  | { t: "fill:hide" }
  /** `site`: the site the password is for. The page script refuses it anywhere else. */
  | { t: "fill:apply"; username: string; password: string; site: string }
  | { t: "fill:resize"; height: number }
  | { t: "gen:apply"; password: string };

/** A password the extension made for a sign-up form, kept so it is never lost (30 minutes, memory only). */
export interface Made {
  tabId: number;
  url: string;
  password: string;
  at: number;
}

export const MADE_TTL_MS = 30 * 60 * 1000;

/** A login waiting for an answer, or for the vault to be opened. */
export interface Pending {
  tabId: number;
  login: Captured;
  /** null when the vault was locked (or closed) and could not be asked. */
  decision: SaveDecision | null;
  /** "save" once the person pressed Save while the vault was locked. */
  answer?: "save";
  at: number;
  /** Shown once after saving ("Saved"), then cleared. */
  result?: { kind: "saved" | "error"; message?: string };
}

export const PENDING_TTL_MS = 2 * 60 * 1000;
export const VAULT_PAGE = "vault/index.html";
