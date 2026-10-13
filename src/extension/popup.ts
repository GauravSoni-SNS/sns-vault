// The toolbar button's small window: open the vault, say if a login is
// waiting, and list passwords made for sign-up forms that were never saved —
// so an account is never left with a password nobody has a copy of.

import type { ToBackground } from "./messages";

const send = <T>(m: ToBackground) => chrome.runtime.sendMessage<T>(m);

document.getElementById("open")!.addEventListener("click", () => {
  void send({ t: "popup:open-vault" }).then(() => window.close());
});

void send<{ waiting: number; made: Array<{ tabId: number; site: string }> }>({ t: "popup:status" }).then((s) => {
  if (!s) return;
  if (s.waiting > 0) {
    document.getElementById("status")!.textContent =
      `${s.waiting} login${s.waiting === 1 ? " is" : "s are"} waiting to be saved. Open your vault to finish.`;
  }
  if (s.made.length === 0) return;
  const box = document.getElementById("made")!;
  box.hidden = false;
  const title = document.createElement("p");
  title.className = "note";
  title.textContent = "Passwords made for new accounts, not saved yet:";
  box.appendChild(title);
  for (const m of s.made) {
    const row = document.createElement("div");
    row.className = "made-row";
    const site = document.createElement("strong");
    site.textContent = m.site;
    const save = document.createElement("button");
    save.type = "button";
    save.className = "primary";
    save.textContent = "Save to vault";
    save.addEventListener("click", () => void send({ t: "popup:save-made", tabId: m.tabId }).then(() => window.close()));
    row.append(site, save);
    box.appendChild(row);
  }
});
