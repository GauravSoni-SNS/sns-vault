// The "Save this login?" box. An extension page shown inside a frame on the
// website, so the website cannot read it, change it, or press its buttons.
// It is told the site, the username and the password's length — never the
// password itself.

import type { Answer, PromptView, ToBackground } from "./messages";

const $ = (id: string) => document.getElementById(id)!;
const send = <T>(m: ToBackground) => chrome.runtime.sendMessage<T>(m);

function render(v: PromptView | null) {
  if (!v) {
    // Nothing waiting (it expired, or was answered in another tab).
    void send({ t: "prompt:answer", answer: "not-now" });
    return;
  }
  const dots = "•".repeat(Math.min(v.passwordLength, 12));
  $("who").textContent = `${v.site} · ${v.username || "(no username)"} · ${dots}`;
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
      note.textContent = "You signed in with a different password than the one saved.";
      ($("save") as HTMLButtonElement).textContent = "Update";
      break;
    case "locked":
      $("title").textContent = "Save this login?";
      note.textContent = v.message ?? "Your vault is locked. Press Save, then open it with your main password.";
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
