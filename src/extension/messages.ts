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
  | { t: "popup:save-made"; tabId: number };

export type ToContent = { t: "prompt:show" } | { t: "prompt:hide" };

export type ToVault =
  | { t: "vault:decide"; url: string; username: string; password: string }
  | { t: "vault:save"; url: string; username: string; password: string; updateId?: string }
  | { t: "vault:matches"; url: string }
  | { t: "vault:fill"; id: string; url: string };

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
    }
  | { ok: false; locked: true }
  | { ok: false; locked: false; error: string; confirm?: boolean };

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
  | { t: "gen:use" };

export type FillToContent =
  | { t: "fill:show" }
  | { t: "fill:hide" }
  | { t: "fill:apply"; username: string; password: string }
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
