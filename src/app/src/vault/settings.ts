// Lock settings. Not secret, and never synced: this is a per-browser preference.
// Stored in localStorage, which can throw or return nothing in a private window,
// so every access is guarded and falls back to the default policy.

import {
  CLIPBOARD_TTL_DEFAULT_MS,
  LOCK_POLICY_DEFAULT,
  PRESENCE_DEFAULT,
  type LockPolicy,
  type PresencePolicy,
} from "./protocol";

const KEY = "sns_vault.lock_policy.v1";
const CLIPBOARD_KEY = "sns_vault.clipboard_ttl.v1";

export function loadLockPolicy(): LockPolicy {
  try {
    const raw = localStorage.getItem(KEY);
    if (!raw) return { ...LOCK_POLICY_DEFAULT };
    const parsed = JSON.parse(raw) as Partial<LockPolicy>;
    return {
      idleMs: clamp(parsed.idleMs, LOCK_POLICY_DEFAULT.idleMs),
      hiddenMs: clamp(parsed.hiddenMs, LOCK_POLICY_DEFAULT.hiddenMs),
      warnMs: clamp(parsed.warnMs, LOCK_POLICY_DEFAULT.warnMs),
    };
  } catch {
    return { ...LOCK_POLICY_DEFAULT };
  }
}

export function saveLockPolicy(p: LockPolicy): void {
  try {
    localStorage.setItem(KEY, JSON.stringify(p));
  } catch {
    // A preference that cannot be persisted is not an error worth interrupting for.
  }
}

/**
 * 0 means "never lock by itself" — a choice the person makes knowingly
 * (owner decision 2026-10-13: long default, Never available, with the risk
 * stated beside it). Otherwise at most 8 hours. The vault still locks when the
 * browser closes and when the Lock button is pressed.
 */
function clamp(v: unknown, fallback: number): number {
  if (typeof v !== "number" || !Number.isFinite(v) || v < 0) return fallback;
  return Math.min(v, 8 * 60 * 60_000);
}

export function loadClipboardTtlMs(): number {
  try {
    const raw = localStorage.getItem(CLIPBOARD_KEY);
    const n = raw === null ? NaN : Number(raw);
    // No "never clear" option: an unbounded clipboard entry is the failure mode
    // this control exists to prevent.
    return Number.isFinite(n) && n >= 5_000 && n <= 120_000 ? n : CLIPBOARD_TTL_DEFAULT_MS;
  } catch {
    return CLIPBOARD_TTL_DEFAULT_MS;
  }
}

export function saveClipboardTtlMs(ms: number): void {
  try {
    localStorage.setItem(CLIPBOARD_KEY, String(ms));
  } catch {
    // A preference that cannot be persisted is not an error worth interrupting for.
  }
}

// ------------------------------------------------------------------ theme

const THEME_KEY = "sns_vault.theme.v1";

/** "system" follows the OS; the other two pin a theme regardless of it. */
export type ThemeChoice = "system" | "light" | "dark";

export function loadTheme(): ThemeChoice {
  try {
    const raw = localStorage.getItem(THEME_KEY);
    return raw === "light" || raw === "dark" ? raw : "system";
  } catch {
    return "system";
  }
}

export function saveTheme(t: ThemeChoice): void {
  try {
    if (t === "system") localStorage.removeItem(THEME_KEY);
    else localStorage.setItem(THEME_KEY, t);
  } catch {
    // Not worth interrupting anyone over.
  }
  applyTheme(t);
}

/**
 * Pin the theme on the root element. "system" removes the attribute so the
 * stylesheet's prefers-color-scheme rules decide.
 */
export function applyTheme(t: ThemeChoice): void {
  const root = document.documentElement;
  if (t === "system") root.removeAttribute("data-theme");
  else root.setAttribute("data-theme", t);
}

// ------------------------------------------------------------ presence gate

const PRESENCE_KEY = "sns_vault.presence.v1";

export function loadPresencePolicy(): PresencePolicy {
  try {
    const raw = localStorage.getItem(PRESENCE_KEY);
    if (!raw) return { ...PRESENCE_DEFAULT };
    const p = JSON.parse(raw) as Partial<PresencePolicy>;
    return {
      enabled: typeof p.enabled === "boolean" ? p.enabled : PRESENCE_DEFAULT.enabled,
      // The worker clamps this too; clamping here keeps the settings screen honest.
      graceMs: typeof p.graceMs === "number" ? Math.min(Math.max(p.graceMs, 10_000), 5 * 60_000) : PRESENCE_DEFAULT.graceMs,
    };
  } catch {
    return { ...PRESENCE_DEFAULT };
  }
}

export function savePresencePolicy(p: PresencePolicy): void {
  try {
    localStorage.setItem(PRESENCE_KEY, JSON.stringify(p));
  } catch {
    // Not worth interrupting anyone over.
  }
}

// ---------------------------------------------------------------- home page
//
// Two small per-browser facts the home page uses to guide someone through
// setting up: when this browser last saved a backup file, and whether they
// have put the checklist away. Neither is secret; both are conveniences, so a
// private window that cannot store them simply shows the checklist again.

const BACKUP_KEY = "sns_vault.last_backup.v1";
const CHECKLIST_KEY = "sns_vault.checklist_hidden.v1";

export function loadLastBackupAt(): number | null {
  try {
    const n = Number(localStorage.getItem(BACKUP_KEY));
    return Number.isFinite(n) && n > 0 ? n : null;
  } catch {
    return null;
  }
}

export function saveLastBackupAt(at: number): void {
  try {
    localStorage.setItem(BACKUP_KEY, String(at));
  } catch {
    /* a convenience, not a record */
  }
}

export function loadChecklistHidden(): boolean {
  try {
    return localStorage.getItem(CHECKLIST_KEY) === "1";
  } catch {
    return false;
  }
}

export function saveChecklistHidden(hidden: boolean): void {
  try {
    if (hidden) localStorage.setItem(CHECKLIST_KEY, "1");
    else localStorage.removeItem(CHECKLIST_KEY);
  } catch {
    /* a convenience, not a record */
  }
}
