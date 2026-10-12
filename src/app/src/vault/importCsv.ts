// Import logins from another password manager's CSV export.
//
// Someone new has 50–200 passwords saved in Chrome; they will not type them in
// one by one. Every major browser and manager can export a CSV file, each with
// its own column names. This module reads the file, recognises the columns,
// and turns rows into vault items — skipping logins the vault already has.
//
// Pure functions: no storage, no network. The page saves the result through
// the worker exactly like a login typed by hand.

import type { RecordInput } from "./protocol";
import { siteOf, titleFor } from "./logins";

/** RFC 4180 CSV: quoted fields, doubled quotes, commas and newlines inside quotes. */
export function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  const src = text.replace(/^﻿/, "");
  for (let i = 0; i < src.length; i++) {
    const c = src[i]!;
    if (quoted) {
      if (c === '"') {
        if (src[i + 1] === '"') {
          field += '"';
          i++;
        } else quoted = false;
      } else field += c;
      continue;
    }
    if (c === '"') quoted = true;
    else if (c === ",") {
      row.push(field);
      field = "";
    } else if (c === "\n" || c === "\r") {
      if (c === "\r" && src[i + 1] === "\n") i++;
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else field += c;
  }
  if (field !== "" || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows.filter((r) => r.some((f) => f.trim() !== ""));
}

/** Column names each exporter uses, most specific first. */
const COLUMNS = {
  title: ["name", "title", "account", "item name"],
  url: ["url", "login_uri", "website", "web site", "login url", "uri", "hostname", "origin"],
  username: ["username", "login_username", "login name", "user name", "user", "email", "login"],
  password: ["password", "login_password", "pass"],
  notes: ["note", "notes", "extra", "comments", "comment"],
} as const;

type Field = keyof typeof COLUMNS;

export type Source = "Chrome / Edge" | "Firefox" | "Bitwarden" | "LastPass" | "1Password" | "Safari" | "CSV file";

function detectSource(header: string[]): Source {
  const h = new Set(header);
  if (h.has("login_uri") && h.has("login_password")) return "Bitwarden";
  if (h.has("httprealm") || h.has("formactionorigin")) return "Firefox";
  if (h.has("grouping") && h.has("extra")) return "LastPass";
  if (h.has("otpauth")) return "Safari";
  if (h.has("name") && h.has("url") && h.has("username") && h.has("password") && h.has("note")) return "Chrome / Edge";
  if (h.has("title") && h.has("website")) return "1Password";
  return "CSV file";
}

export interface ImportPlan {
  source: Source;
  /** New logins, ready to save. */
  toAdd: RecordInput[];
  /** Rows for a site + username the vault already has: left as they are. */
  alreadySaved: number;
  /** The same login twice in the file: kept once. */
  duplicates: number;
  /** Rows with no password (Bitwarden notes, cards…), or unreadable. */
  skipped: number;
}

export class ImportError extends Error {}

/**
 * Turn an export file into new vault items. `existing` is what the vault
 * already holds (site + username are enough to recognise a login).
 */
export function planImport(text: string, existing: ReadonlyArray<{ url: string; username: string }>): ImportPlan {
  const rows = parseCsv(text);
  if (rows.length < 2) throw new ImportError("That file has no logins in it.");
  const header = rows[0]!.map((h) => h.trim().toLowerCase());
  const col = {} as Record<Field, number>;
  for (const f of Object.keys(COLUMNS) as Field[]) {
    col[f] = COLUMNS[f].map((name) => header.indexOf(name)).find((i) => i >= 0) ?? -1;
  }
  if (col.password < 0 || (col.url < 0 && col.title < 0)) {
    throw new ImportError(
      "This doesn't look like a password export. In Chrome: Settings → Passwords → Export passwords, then choose that file.",
    );
  }

  const key = (url: string, username: string) => `${siteOf(url)?.site ?? url.trim().toLowerCase()}\u0000${username.trim().toLowerCase()}`;
  const have = new Set(existing.map((e) => key(e.url, e.username)));
  const seen = new Set<string>();
  const plan: ImportPlan = { source: detectSource(header), toAdd: [], alreadySaved: 0, duplicates: 0, skipped: 0 };

  for (const r of rows.slice(1)) {
    const get = (f: Field) => (col[f] >= 0 ? (r[col[f]] ?? "").trim() : "");
    const password = col.password >= 0 ? (r[col.password] ?? "") : "";
    const url = get("url");
    const username = get("username");
    if (!password) {
      plan.skipped++;
      continue;
    }
    const k = key(url, username);
    if (have.has(k)) {
      plan.alreadySaved++;
      continue;
    }
    // Within the file, a repeat is the same login with the same password; two
    // subdomains with different passwords (mail.corp.com, hr.corp.com) are both kept.
    const dupKey = `${k}\u0000${password}`;
    if (seen.has(dupKey)) {
      plan.duplicates++;
      continue;
    }
    seen.add(dupKey);
    const site = siteOf(url);
    const title = get("title") || (site ? titleFor(site) : url) || "Imported login";
    plan.toAdd.push({ title, username, password, url, notes: get("notes"), tags: [] });
  }
  return plan;
}
