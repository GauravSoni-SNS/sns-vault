// The card shown under a login field: this site's saved logins, "+ Add a
// login", and — when the vault is locked or wants "confirm it's you" — a box
// for the main password, so nobody has to leave the site.
// An extension page inside a frame: the website can't read it or choose from
// it. It knows titles and usernames only — a saved password goes from the
// vault straight to the field when the person picks a login.

import { lengthFor, strongPassword } from "../app/src/vault/strongPassword";
import type { FillToBackground, FillView } from "./messages";

const $ = (id: string) => document.getElementById(id)!;
/**
 * Ask the background. Never throws: a frame or popup left open while the
 * extension is reloaded is orphaned, and every call then fails ("Extension
 * context invalidated") — it answers null and the frame just goes quiet.
 */
const send = <T>(m: FillToBackground): Promise<T | null> => {
  try {
    return chrome.runtime.sendMessage<T>(m).catch(() => null);
  } catch {
    return Promise.resolve(null);
  }
};

let current: FillView | null = null;

function el<K extends keyof HTMLElementTagNameMap>(tag: K, props: Record<string, unknown> = {}, ...kids: Array<Node | string>): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  Object.assign(e, props);
  e.append(...kids);
  return e;
}

/** Tell the page how tall the card is, so its frame fits without scrolling. */
function fit() {
  requestAnimationFrame(() => {
    // The bottom of the last thing shown, not the frame's own height (main fills the frame).
    const main = document.querySelector("main")!;
    let bottom = 0;
    for (const c of main.children) if (!(c as HTMLElement).hidden) bottom = Math.max(bottom, c.getBoundingClientRect().bottom);
    void send({ t: "fill:size", height: Math.ceil(bottom + parseFloat(getComputedStyle(main).paddingBottom) + 2) });
  });
}

/**
 * A main-password box: unlock, or "confirm it's you". The typed password goes
 * to the vault for one check and the field is cleared straight away.
 */
function passwordBox(label: string, button: string, verb: "fill:unlock" | "fill:confirm") {
  const input = el("input", { type: "password", autocomplete: "current-password", required: true, placeholder: "Main password" });
  input.setAttribute("aria-label", label);
  const go = el("button", { type: "submit", className: "primary", textContent: button });
  const error = el("p", { className: "error", hidden: true });
  const form = el("form", { className: "pw-form" }, el("label", { textContent: label }, input), error, el("div", { className: "actions" }, go));
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const passphrase = input.value;
    if (!passphrase) return;
    input.value = "";
    go.disabled = input.disabled = true;
    go.textContent = verb === "fill:unlock" ? "Opening…" : "Checking…";
    error.hidden = true;
    const problem = await send<string | null>({ t: verb, passphrase }).catch(() => "Couldn't reach your vault. Tap Open my vault.");
    if (problem) {
      error.textContent = problem;
      error.hidden = false;
      go.disabled = input.disabled = false;
      go.textContent = button;
      input.focus();
      fit();
      return;
    }
    await refresh();
  });
  setTimeout(() => input.focus(), 0);
  return form;
}

/** "+ Add a login": username and password for this site, saved to the vault and put into the page. */
function addForm(site: string) {
  const list = $("list");
  const note = $("note");
  const actions = $("actions");
  list.replaceChildren();
  actions.hidden = true;
  note.textContent = `Add a login for ${site}`;

  const user = el("input", { type: "text", autocomplete: "off", placeholder: "Email or username" });
  user.setAttribute("aria-label", "Email or username");
  const pass = el("input", { type: "text", autocomplete: "off", spellcheck: false, placeholder: "Password", className: "mono" });
  pass.setAttribute("aria-label", "Password");
  const make = el("button", { type: "button", textContent: "Make a strong one" });
  make.addEventListener("click", () => {
    pass.value = strongPassword(lengthFor(0));
    pass.focus();
  });
  const save = el("button", { type: "submit", className: "primary", textContent: "Save and fill in" });
  const back = el("button", { type: "button", textContent: "Back" });
  back.addEventListener("click", () => render(current));
  const error = el("p", { className: "error", hidden: true });
  const form = el(
    "form",
    { className: "add-form" },
    user,
    el("div", { className: "pw-row" }, pass, make),
    error,
    el("div", { className: "actions" }, save, back),
  );
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!pass.value) {
      error.textContent = "Type a password, or make a strong one.";
      error.hidden = false;
      fit();
      return;
    }
    save.disabled = true;
    save.textContent = "Saving…";
    const problem = await send<string | null>({ t: "fill:add", username: user.value.trim(), password: pass.value }).catch(
      () => "Couldn't reach your vault.",
    );
    if (problem) {
      error.textContent = problem;
      error.hidden = false;
      save.disabled = false;
      save.textContent = "Save and fill in";
      fit();
    }
    // On success the card is closed by the extension and the site's fields are filled.
  });
  list.append(el("li", {}, form));
  user.focus();
  fit();
}

function addButton(site: string) {
  const b = el("button", { type: "button", className: "add-login", textContent: "+ Add a login" });
  b.addEventListener("click", () => addForm(site));
  return el("li", {}, b);
}

/** Under a main-password box: the vault tab, for anyone who prefers it (or needs it, e.g. to sign in). */
function showOpenInstead() {
  const open = $("open");
  open.className = "link";
  open.textContent = "Open my vault instead";
  $("actions").hidden = false;
}

function render(v: FillView | null) {
  current = v;
  const list = $("list");
  const note = $("note");
  const actions = $("actions");
  list.replaceChildren();
  actions.hidden = true;
  note.className = "note";
  if (!v) {
    void send({ t: "fill:close" });
    return;
  }
  switch (v.kind) {
    case "matches":
      note.textContent = v.matches.length ? `Saved logins for ${v.site}:` : `No saved login for ${v.site} yet.`;
      for (const m of v.matches) {
        const title = el("strong", { textContent: m.title || v.site });
        const user = el("small", {
          textContent: m.guarded ? `${m.username || "(no username)"} · open it in the vault` : m.username || "(no username)",
        });
        const b = el("button", { type: "button", disabled: m.guarded }, title, user);
        b.addEventListener("click", () => void send({ t: "fill:choose", id: m.id }).then(refresh));
        list.appendChild(el("li", {}, b));
      }
      list.appendChild(addButton(v.site));
      break;
    case "locked":
      note.textContent = `Your vault is locked. Unlock it to fill your login for ${v.site}.`;
      list.appendChild(el("li", {}, passwordBox("Main password", "Unlock", "fill:unlock")));
      showOpenInstead();
      break;
    case "confirm":
      note.textContent = `Confirm it's you to fill your login for ${v.site}.`;
      list.appendChild(el("li", {}, passwordBox("Main password", "Confirm and fill in", "fill:confirm")));
      showOpenInstead();
      break;
    case "lookalike": {
      const ok = el("button", { type: "button", textContent: "Close" });
      ok.addEventListener("click", () => void send({ t: "fill:close" }));
      list.appendChild(
        el(
          "li",
          { className: "warn-box" },
          el("strong", { textContent: "⚠ This may be a fake site" }),
          el("span", { textContent: `${v.site} is not ${v.imitates}, where your login is saved. Nothing was filled.` }),
          ok,
        ),
      );
      break;
    }
    case "error":
      note.textContent = v.message;
      break;
    case "suggest": {
      note.textContent = `Use a strong password for ${v.site}?`;
      const use = el("button", { type: "button", className: "primary", textContent: "Use it" });
      use.addEventListener("click", () => void send({ t: "gen:use" }));
      const no = el("button", { type: "button", textContent: "No thanks" });
      no.addEventListener("click", () => void send({ t: "fill:close" }));
      list.appendChild(
        el(
          "li",
          {},
          el("code", { className: "made", textContent: v.password }),
          el("small", { textContent: "Made on this device. You'll be asked to save it after you sign up." }),
          el("div", { className: "actions" }, use, no),
        ),
      );
      break;
    }
  }
  fit();
}

async function refresh() {
  render(await send<FillView | null>({ t: "fill:get" }));
}

$("close").addEventListener("click", () => void send({ t: "fill:close" }));
$("open").addEventListener("click", () => void send({ t: "fill:open-vault" }));
void refresh();
