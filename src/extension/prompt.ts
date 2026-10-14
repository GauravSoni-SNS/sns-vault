// The "Save this login?" box. An extension page shown inside a frame on the
// website, so the website cannot read it, change it, or press its buttons.
// It is told the site, the username and the password's length — never the
// password itself.

import type { Answer, PromptView, ToBackground } from "./messages";

const $ = (id: string) => document.getElementById(id)!;
/**
 * Ask the background. Never throws: a frame or popup left open while the
 * extension is reloaded is orphaned, and every call then fails ("Extension
 * context invalidated") — it answers null and the frame just goes quiet.
 */
const send = <T>(m: ToBackground): Promise<T | null> => {
  try {
    return chrome.runtime.sendMessage<T>(m).catch(() => null);
  } catch {
    return Promise.resolve(null);
  }
};

function render(v: PromptView | null) {
  if (!v) {
    // Nothing waiting (it expired, or was answered in another tab).
    void send({ t: "prompt:answer", answer: "not-now" });
    return;
  }
  const dots = "•".repeat(Math.min(v.passwordLength, 8));
  const site = document.createElement("strong");
  site.textContent = v.site;
  const user = document.createElement("span");
  user.textContent = `${v.username || "(no username)"} · ${dots}`;
  $("who").replaceChildren(site, user);
  const note = $("note");
  const actions = $("actions");
  note.textContent = "";
  actions.hidden = false;
  ($("save") as HTMLButtonElement).textContent = "Save";

  switch (v.kind) {
    case "save":
      $("title").textContent = "Save this login?";
      break;
    case "update":
      $("title").textContent = "Update the saved password?";
      note.textContent = "It's different from the one in your vault.";
      ($("save") as HTMLButtonElement).textContent = "Update";
      break;
    case "locked":
      $("title").textContent = "Save this login?";
      note.textContent = v.message ?? "Your vault is locked — press Save, then open it.";
      break;
    case "saved":
      $("title").textContent = "Saved ✓";
      note.textContent = "It's in your vault now.";
      actions.hidden = true;
      setTimeout(() => void answer("not-now"), 2500);
      break;
    case "error":
      $("title").textContent = "Couldn't save it";
      note.textContent = v.message ?? "Open SNS Vault and add it there.";
      ($("save") as HTMLButtonElement).textContent = "Try again";
      break;
  }
}

async function refresh() {
  render(await send<PromptView | null>({ t: "prompt:get" }));
}

async function answer(a: Answer) {
  await send({ t: "prompt:answer", answer: a });
  await refresh();
}

$("save").addEventListener("click", () => void answer("save"));
$("not-now").addEventListener("click", () => void answer("not-now"));
$("close").addEventListener("click", () => void answer("not-now"));
$("never").addEventListener("click", () => void answer("never"));

void refresh();
// While waiting for the vault to open, keep the box current.
setInterval(() => void refresh(), 1500);
