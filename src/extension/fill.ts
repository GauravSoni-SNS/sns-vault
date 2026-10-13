// The list of saved logins for this site, shown under a login field.
// An extension page inside a frame: the website can't read it or choose from
// it. It knows titles and usernames only — the password goes from the vault
// straight to the field when the person picks a login.

import type { FillToBackground, FillView } from "./messages";

const $ = (id: string) => document.getElementById(id)!;
const send = <T>(m: FillToBackground) => chrome.runtime.sendMessage<T>(m);

function render(v: FillView | null) {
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
      note.textContent = `Saved logins for ${v.site}:`;
      for (const m of v.matches) {
        const li = document.createElement("li");
        const b = document.createElement("button");
        b.type = "button";
        const title = document.createElement("strong");
        title.textContent = m.title || v.site;
        const user = document.createElement("small");
        user.textContent = m.guarded ? `${m.username || "(no username)"} · open it in the vault` : m.username || "(no username)";
        b.append(title, user);
        b.disabled = m.guarded;
        b.addEventListener("click", () => void send({ t: "fill:choose", id: m.id }).then(refresh));
        li.appendChild(b);
        list.appendChild(li);
      }
      break;
    case "locked":
      note.textContent = `Your vault is locked. Open it to fill your login for ${v.site}, then tap this field again.`;
      actions.hidden = false;
      break;
    case "confirm":
      note.textContent = "Confirm it's you in your vault (it just opened), then tap this field again.";
      actions.hidden = false;
      break;
    case "lookalike": {
      const box = document.createElement("li");
      box.className = "warn-box";
      const head = document.createElement("strong");
      head.textContent = "⚠ This may be a fake site";
      const body = document.createElement("span");
      body.textContent = `${v.site} is not ${v.imitates}, where your login is saved. Nothing was filled.`;
      const ok = document.createElement("button");
      ok.type = "button";
      ok.textContent = "Close";
      ok.addEventListener("click", () => void send({ t: "fill:close" }));
      box.append(head, body, ok);
      list.appendChild(box);
      break;
    }
    case "error":
      note.textContent = v.message;
      break;
    case "suggest": {
      note.textContent = `Use a strong password for ${v.site}?`;
      const li = document.createElement("li");
      const pw = document.createElement("code");
      pw.className = "made";
      pw.textContent = v.password;
      const why = document.createElement("small");
      why.textContent = "Made on this device. You'll be asked to save it after you sign up.";
      const row = document.createElement("div");
      row.className = "actions";
      const use = document.createElement("button");
      use.type = "button";
      use.className = "primary";
      use.textContent = "Use it";
      use.addEventListener("click", () => void send({ t: "gen:use" }));
      const no = document.createElement("button");
      no.type = "button";
      no.textContent = "No thanks";
      no.addEventListener("click", () => void send({ t: "fill:close" }));
      row.append(use, no);
      li.append(pw, why, row);
      list.appendChild(li);
      break;
    }
  }
}

async function refresh() {
  render(await send<FillView | null>({ t: "fill:get" }));
}

$("close").addEventListener("click", () => void send({ t: "fill:close" }));
$("open").addEventListener("click", () => void send({ t: "fill:open-vault" }));
void refresh();
