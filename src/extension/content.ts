// Runs in every web page (in Chrome's isolated world — the page's own scripts
// cannot see this code or its variables).
//
// Two jobs only:
//   1. Notice a login being sent, and hand site + username + password to the
//      background straight away. Nothing is kept here.
//   2. Show the "Save this login?" question when the background asks — as an
//      extension page inside a frame, in a closed shadow root, so the web page
//      can neither read the question nor fake it.

import { siteOf } from "../app/src/vault/logins";
import type { Captured, FillToBackground, FillToContent, ToBackground, ToContent } from "./messages";

/**
 * False once this copy of the script is orphaned: the extension was reloaded,
 * updated or removed while the tab stayed open. Every call into chrome.runtime
 * then throws "Extension context invalidated" — synchronously, so .catch() does
 * not see it — which filled the extension's Errors page. An orphaned copy just
 * goes quiet; the new copy takes over when the page is next loaded.
 */
const alive = () => {
  try {
    return Boolean(chrome.runtime?.id);
  } catch {
    return false;
  }
};

function post(m: ToBackground | FillToBackground) {
  if (!alive()) return;
  try {
    chrome.runtime.sendMessage(m).catch(() => undefined);
  } catch {
    /* orphaned between the check and the call */
  }
}

/** An extension page to show inside a frame; null when this copy is orphaned. */
function extensionUrl(path: string): string | null {
  if (!alive()) return null;
  try {
    return chrome.runtime.getURL(path);
  } catch {
    return null;
  }
}

const send = (m: ToBackground) => post(m);

/**
 * The SNS Vault website itself (it carries <meta name="sns-vault" content="app">):
 * its forms hold the main password, so nothing here is ever caught, filled or offered.
 */
const isVaultPage = () => document.querySelector('meta[name="sns-vault"][content="app"]') !== null;

// ------------------------------------------------------------ catching a login

const USERNAME_HINT = /user|email|e-mail|login|account|phone|mobile|identifier|id$/i;

function visible(el: HTMLElement): boolean {
  const r = el.getBoundingClientRect();
  return r.width > 0 && r.height > 0 && getComputedStyle(el).visibility !== "hidden";
}

function passwordFields(root: ParentNode): HTMLInputElement[] {
  return [...root.querySelectorAll<HTMLInputElement>('input[type="password"]')].filter((i) => i.value && visible(i));
}

/** The username is the last visible text-like field before the password. */
function usernameFor(password: HTMLInputElement, root: ParentNode): string {
  const fields = [...root.querySelectorAll<HTMLInputElement>("input")].filter(
    (i) => ["text", "email", "tel", ""].includes(i.type) && i.value.trim() && visible(i),
  );
  const before = fields.filter((f) => f.compareDocumentPosition(password) & Node.DOCUMENT_POSITION_FOLLOWING);
  const hinted = (f: HTMLInputElement) =>
    f.autocomplete === "username" || f.autocomplete === "email" || USERNAME_HINT.test(`${f.name} ${f.id} ${f.placeholder}`);
  const pick = [...before].reverse().find(hinted) ?? before[before.length - 1] ?? fields.find(hinted);
  return pick?.value.trim() ?? "";
}

let lastSent = "";

function capture(root: ParentNode) {
  if (isVaultPage()) return;
  const pw = passwordFields(root);
  if (pw.length === 0) return;
  // On a sign-up or change-password form the last field holds the new password.
  const newPw = pw.find((p) => p.autocomplete === "new-password");
  const password = (newPw ?? pw[pw.length - 1])!.value;
  const signup = Boolean(newPw) || pw.length >= 2;
  const login: Captured = { url: location.href, username: usernameFor(pw[0]!, root), password, signup };
  // The same login is often seen twice (a click, then a submit): send it once.
  const key = `${login.username}\u0000${login.password}`;
  if (key === lastSent) return;
  lastSent = key;
  void send({ t: "captured", login });
}

// A form being submitted is the clearest sign.
document.addEventListener("submit", (e) => capture((e.target as HTMLFormElement) ?? document), true);

// Many sites sign in with a script instead of a real form submit: catch the
// press of a "Sign in" button, or Enter in a password field, just before it happens.
document.addEventListener(
  "click",
  (e) => {
    const b = (e.target as HTMLElement | null)?.closest('button, input[type="submit"], [role="button"]');
    if (!b) return;
    const form = b.closest("form");
    if (form || passwordFields(document).length) capture(form ?? document);
  },
  true,
);
document.addEventListener(
  "keydown",
  (e) => {
    const t = e.target as HTMLInputElement | null;
    if (e.key === "Enter" && t?.type === "password") capture(t.form ?? document);
  },
  true,
);

// ------------------------------------------------------------ showing the question

let host: HTMLElement | null = null;

function showPrompt() {
  if (host || isVaultPage()) return;
  host = document.createElement("sns-vault-prompt");
  host.style.cssText = "all: initial; position: fixed; top: 12px; right: 12px; z-index: 2147483647;";
  // Closed: page scripts get no handle on what is inside.
  const shadow = host.attachShadow({ mode: "closed" });
  const frame = document.createElement("iframe");
  const promptUrl = extensionUrl("prompt.html");
  if (!promptUrl) {
    host = null;
    return;
  }
  frame.src = promptUrl;
  frame.title = "SNS Vault";
  frame.style.cssText =
    "width: 360px; height: 204px; border: 0; border-radius: 14px; box-shadow: 0 18px 50px rgba(0,0,0,.35); color-scheme: normal;";
  frame.setAttribute("allow", "");
  shadow.appendChild(frame);
  document.documentElement.appendChild(host);
}

function hidePrompt() {
  host?.remove();
  host = null;
}

chrome.runtime.onMessage.addListener((m: ToContent) => {
  if (m.t === "prompt:show") showPrompt();
  if (m.t === "prompt:hide") hidePrompt();
});

// After a sign-in the page usually reloads or moves on: ask whether a question is waiting for this tab.
if (!isVaultPage()) void send({ t: "page:ready" });

// ------------------------------------------------------------ filling a saved login
//
// Focusing a login field asks the background which saved logins fit this exact
// site. The list is an extension frame, like the question above: the page
// cannot read it or choose from it. Only a choice made in that frame fills the
// fields — and nothing is ever submitted for the person.

let activeField: HTMLInputElement | null = null;
let fillHost: HTMLElement | null = null;
let lastFocusAsk = 0;

function isLoginField(i: HTMLInputElement): boolean {
  if (i.type === "password") return true;
  if (!["text", "email", "tel", ""].includes(i.type)) return false;
  const scope = i.form ?? document;
  return (
    scope.querySelector('input[type="password"]') !== null &&
    (i.autocomplete === "username" || i.autocomplete === "email" || USERNAME_HINT.test(`${i.name} ${i.id} ${i.placeholder}`))
  );
}

/** A field for choosing a new password: sign-up and change-password forms. */
function isNewPasswordField(i: HTMLInputElement): boolean {
  if (i.type !== "password") return false;
  if (i.autocomplete === "new-password") return true;
  if (i.autocomplete === "current-password") return false;
  const scope = i.form ?? document;
  return scope.querySelectorAll('input[type="password"]').length >= 2 || /new|confirm|signup|sign-up|register|create/i.test(`${i.name} ${i.id}`);
}

/** A login or new-password field was entered or tapped: ask what to offer under it. */
function offerFor(t: EventTarget | null, minGapMs: number) {
  if (isVaultPage() || !(t instanceof HTMLInputElement) || !visible(t)) return;
  const newPassword = isNewPasswordField(t);
  if (!newPassword && !isLoginField(t)) return;
  activeField = t;
  // A new-password field already holding a value (typed or filled) needs no offer.
  if (newPassword && t.value) return;
  if (Date.now() - lastFocusAsk < minGapMs) return;
  lastFocusAsk = Date.now();
  const ask: FillToBackground = newPassword ? { t: "gen:focus", maxLength: t.maxLength } : { t: "fill:focus" };
  post(ask);
}

document.addEventListener("focusin", (e) => offerFor(e.target, 1500), true);
// Tapping a field that already has the cursor brings the card back (after it was
// closed, or after unlocking in the vault) — focus alone would not fire again.
document.addEventListener(
  "click",
  (e) => {
    if (!fillHost && e.target === document.activeElement) offerFor(e.target, 300);
  },
  true,
);

/** Put a made password into the new-password field and its "type it again" twin. */
function applyMade(password: string) {
  const field = activeField;
  if (!field?.isConnected) return;
  const scope: ParentNode = field.form ?? document;
  const targets = [...scope.querySelectorAll<HTMLInputElement>('input[type="password"]')].filter(
    (i) => visible(i) && i.autocomplete !== "current-password" && (i === field || isNewPasswordField(i)),
  );
  for (const t of targets) setValue(t, password);
  field.focus();
}

function showFill() {
  if (isVaultPage() || !activeField?.isConnected) return;
  hideFill();
  const r = activeField.getBoundingClientRect();
  fillHost = document.createElement("sns-vault-fill");
  const top = Math.round(r.bottom + window.scrollY + 6);
  const left = Math.round(Math.max(8, Math.min(r.left + window.scrollX, window.scrollX + innerWidth - 336)));
  fillHost.style.cssText = `all: initial; position: absolute; top: ${top}px; left: ${left}px; z-index: 2147483647;`;
  const shadow = fillHost.attachShadow({ mode: "closed" });
  const frame = document.createElement("iframe");
  const fillUrl = extensionUrl("fill.html");
  if (!fillUrl) {
    fillHost = null;
    return;
  }
  frame.src = fillUrl;
  frame.title = "SNS Vault";
  frame.style.cssText =
    "width: 320px; height: 210px; border: 0; border-radius: 12px; box-shadow: 0 14px 40px rgba(0,0,0,.3); color-scheme: normal;";
  shadow.appendChild(frame);
  fillFrame = frame;
  document.documentElement.appendChild(fillHost);
}

let fillFrame: HTMLIFrameElement | null = null;

/** The card says how tall its content is; keep it within reason. */
function resizeFill(height: number) {
  if (!fillFrame || !Number.isFinite(height)) return;
  fillFrame.style.height = `${Math.round(Math.min(Math.max(height, 120), 420))}px`;
}

function hideFill() {
  fillHost?.remove();
  fillHost = null;
  fillFrame = null;
}

/** Put a value into a field the way typing would, so the site's own scripts notice it. */
function setValue(input: HTMLInputElement, value: string) {
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
  setter?.call(input, value);
  input.dispatchEvent(new Event("input", { bubbles: true }));
  input.dispatchEvent(new Event("change", { bubbles: true }));
}

/** Filled from the toolbar popup with no field picked yet: the page's visible password field. */
function defaultField(): HTMLInputElement | null {
  return [...document.querySelectorAll<HTMLInputElement>('input[type="password"]')].find(visible) ?? null;
}

function applyFill(username: string, password: string, site: string): boolean {
  // The background checked the tab; this checks the page itself, in case it
  // navigated in between. A password for one site is never typed into another.
  if (siteOf(location.href)?.site !== site) return false;
  const field = activeField?.isConnected ? activeField : defaultField();
  if (!field) return false;
  const scope: ParentNode = field.form ?? document;
  const pw = [...scope.querySelectorAll<HTMLInputElement>('input[type="password"]')].find(visible);
  if (pw) setValue(pw, password);
  if (username) {
    const candidates = [...scope.querySelectorAll<HTMLInputElement>("input")].filter(
      (i) => ["text", "email", "tel", ""].includes(i.type) && visible(i) && (!pw || i.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING),
    );
    const user =
      candidates.find((i) => i.autocomplete === "username" || i.autocomplete === "email") ??
      [...candidates].reverse().find((i) => USERNAME_HINT.test(`${i.name} ${i.id} ${i.placeholder}`)) ??
      candidates[candidates.length - 1];
    if (user) setValue(user, username);
  }
  (pw ?? field).focus();
  return true;
}

chrome.runtime.onMessage.addListener((m: FillToContent, _sender, reply) => {
  // Answered, so the background knows whether the login really went in.
  if (m.t === "fill:apply") reply(applyFill(m.username, m.password, m.site));
  if (m.t === "fill:show") showFill();
  if (m.t === "fill:hide") hideFill();
  if (m.t === "fill:resize") resizeFill(m.height);
  if (m.t === "gen:apply") applyMade(m.password);
});

// Close the list on Escape or a click elsewhere on the page.
document.addEventListener("keydown", (e) => e.key === "Escape" && hideFill(), true);
document.addEventListener(
  "mousedown",
  (e) => {
    if (fillHost && e.target !== fillHost && e.target !== activeField) hideFill();
  },
  true,
);
