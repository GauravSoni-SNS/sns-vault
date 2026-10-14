// "Save this login?" and "fill this login?" — the decisions, with no UI.
//
// Shared by the web app today and the browser extension, desktop and mobile
// apps later (SAVE_AND_FILL_PLAN.md §4). Pure functions: nothing here touches
// keys, storage or the network, so every rule can be tested on its own.
//
// The one rule everything rests on: a login belongs to a *site*, and a site is
// the registrable domain — `accounts.google.com` and `mail.google.com` are the
// same site; `google.com.evil.io` is not; `alice.github.io` and `bob.github.io`
// are two different sites. Matching is always by equality, never "contains".

/** Two-label endings under which each name is a separate owner. */
const MULTI_LABEL_SUFFIXES = new Set([
  // Country second levels people meet most (India first: our users).
  "co.in", "net.in", "org.in", "gov.in", "ac.in", "edu.in", "res.in", "firm.in", "gen.in", "ind.in", "nic.in",
  "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "sch.uk", "nhs.uk",
  "com.au", "net.au", "org.au", "edu.au", "gov.au",
  "co.nz", "org.nz", "govt.nz",
  "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
  "com.br", "com.cn", "com.sg", "com.my", "com.hk", "com.tw", "com.mx", "com.ar", "com.tr", "com.sa", "com.pk",
  "com.bd", "com.np", "com.lk", "com.ng", "com.eg", "co.za", "co.ke", "co.id", "co.th", "co.kr", "co.il", "ae.org",
  // Hosting where every customer gets their own name.
  "github.io", "gitlab.io", "vercel.app", "netlify.app", "pages.dev", "workers.dev", "web.app", "firebaseapp.com",
  "appspot.com", "herokuapp.com", "blogspot.com", "azurewebsites.net", "cloudfront.net", "onrender.com",
  "fly.dev", "glitch.me", "replit.app", "wordpress.com", "wixsite.com", "myshopify.com", "s3.amazonaws.com",
]);

export interface Site {
  /** https: or http: (anything else is not a website login). */
  scheme: "https:" | "http:";
  /** The full host, lower-case, e.g. `accounts.google.com`. */
  host: string;
  /** The registrable domain, e.g. `google.com`; a bare IP or `localhost` is its own site. */
  site: string;
}

/** The site a URL belongs to, or null for anything that isn't an http(s) web address. */
export function siteOf(url: string): Site | null {
  let u: URL;
  try {
    // People type "github.com" without a scheme; treat that as https.
    u = new URL(/^[a-z][a-z0-9+.-]*:/i.test(url.trim()) ? url.trim() : `https://${url.trim()}`);
  } catch {
    return null;
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") return null;
  const host = u.hostname.toLowerCase().replace(/\.$/, "");
  if (!host) return null;
  return { scheme: u.protocol, host, site: registrable(host) };
}

function registrable(host: string): string {
  if (host === "localhost" || /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith("[")) return host;
  const labels = host.split(".");
  if (labels.length <= 2) return host;
  const lastTwo = labels.slice(-2).join(".");
  const lastThree = labels.slice(-3).join(".");
  // Three-label hosting suffixes (s3.amazonaws.com) first, then two-label ones.
  if (MULTI_LABEL_SUFFIXES.has(lastThree)) return labels.slice(-4).join(".");
  if (MULTI_LABEL_SUFFIXES.has(lastTwo)) return lastThree;
  return lastTwo;
}

/** A readable title for a new login, e.g. `accounts.google.com` → "Google". */
export function titleFor(site: Site): string {
  // An address like 127.0.0.1 has no name to take the first part of.
  if (/^[\d.]+$|:/.test(site.site)) return site.site;
  const first = site.site.split(".")[0] ?? site.site;
  return first.charAt(0).toUpperCase() + first.slice(1);
}

/** Whether a saved login may be offered on a page. Exact site; https never downgrades to http. */
export function canFill(savedUrl: string, pageUrl: string): boolean {
  const saved = siteOf(savedUrl);
  const page = siteOf(pageUrl);
  if (!saved || !page) return false;
  if (saved.site !== page.site) return false;
  if (saved.scheme === "https:" && page.scheme === "http:") return false;
  return true;
}

function sameUser(a: string, b: string): boolean {
  return a.trim().toLowerCase() === b.trim().toLowerCase();
}

export interface SavedLogin {
  id: string;
  url: string;
  username: string;
  password: string;
}

export interface Captured {
  url: string;
  username: string;
  password: string;
}

export type SaveDecision =
  | { kind: "save"; title: string }
  | { kind: "update"; id: string }
  | { kind: "none"; reason: "not-a-website" | "no-password" | "never" | "already-saved" };

/**
 * What to ask after someone signs in (SAVE_AND_FILL_PLAN.md §4.3): save a new
 * login, update a changed password, or say nothing.
 *
 * `never` holds sites (registrable domains) the person said never to ask about.
 */
export function decideSave(captured: Captured, saved: readonly SavedLogin[], never: ReadonlySet<string>): SaveDecision {
  const site = siteOf(captured.url);
  if (!site) return { kind: "none", reason: "not-a-website" };
  if (!captured.password) return { kind: "none", reason: "no-password" };
  if (never.has(site.site)) return { kind: "none", reason: "never" };

  const here = saved.filter((s) => siteOf(s.url)?.site === site.site);
  const sameName = here.filter((s) => sameUser(s.username, captured.username));
  if (sameName.some((s) => s.password === captured.password)) return { kind: "none", reason: "already-saved" };
  // One saved login for this person on this site, with another password: they changed it.
  if (sameName.length > 0) return { kind: "update", id: sameName[0]!.id };
  return { kind: "save", title: titleFor(site) };
}

// ------------------------------------------------------------- lookalikes

/** Characters people (and attackers) swap to fake a name: `paypa1`, `rnicrosoft`. */
function skeleton(label: string): string {
  return label
    .toLowerCase()
    .replace(/rn/g, "m")
    .replace(/vv/g, "w")
    .replace(/[1|i!]/g, "l")
    .replace(/0/g, "o")
    .replace(/3/g, "e")
    .replace(/5/g, "s")
    .replace(/[-_]/g, "");
}

function withinOneEdit(a: string, b: string): boolean {
  if (Math.abs(a.length - b.length) > 1) return false;
  let i = 0;
  let j = 0;
  let edits = 0;
  while (i < a.length && j < b.length) {
    if (a[i] === b[j]) {
      i++;
      j++;
      continue;
    }
    if (++edits > 1) return false;
    if (a.length > b.length) i++;
    else if (b.length > a.length) j++;
    else {
      i++;
      j++;
    }
  }
  return edits + (a.length - i) + (b.length - j) <= 1;
}

/**
 * If a page's site looks like one of the person's saved sites without being
 * it, return the saved site it imitates — so the app can warn instead of fill.
 */
export function lookalikeOf(pageUrl: string, savedUrls: readonly string[]): string | null {
  const page = siteOf(pageUrl);
  if (!page) return null;
  const pageName = page.site.split(".")[0] ?? "";
  for (const url of savedUrls) {
    const saved = siteOf(url);
    if (!saved || saved.site === page.site) continue;
    const savedName = saved.site.split(".")[0] ?? "";
    // Same name on another ending (paypal.com vs paypal.co.in) is often the same company: not flagged.
    if (savedName === pageName) continue;
    const punycode = page.host.split(".").some((l) => l.startsWith("xn--"));
    if (skeleton(savedName) === skeleton(pageName)) return saved.site;
    if (savedName.length >= 5 && withinOneEdit(savedName, pageName)) return saved.site;
    if (punycode && pageName.length > 0 && skeleton(savedName).slice(0, 3) === skeleton(pageName).slice(0, 3)) return saved.site;
  }
  return null;
}

// ------------------------------------------------- "never ask" while locked

/**
 * The key a site is stored under in a device's local "never ask" list
 * (SAVE_AND_FILL_PLAN.md §4.4): an HMAC of the site with a per-device secret,
 * so the list answers "is this site on it?" while the vault is locked without
 * keeping the site names readable on disk.
 */
export async function neverKey(site: string, deviceSecret: Uint8Array<ArrayBuffer>): Promise<string> {
  const key = await crypto.subtle.importKey("raw", deviceSecret, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`sns-never-ask:${site}`));
  return Array.from(new Uint8Array(mac), (b) => b.toString(16).padStart(2, "0")).join("");
}
