// The toolbar button's small window: open the vault, and say if a login is waiting.

import type { ToBackground } from "./messages";

const send = <T>(m: ToBackground) => chrome.runtime.sendMessage<T>(m);

document.getElementById("open")!.addEventListener("click", () => {
  void send({ t: "popup:open-vault" }).then(() => window.close());
});

void send<{ waiting: number }>({ t: "popup:status" }).then((s) => {
  if (s && s.waiting > 0) {
    document.getElementById("status")!.textContent =
      `${s.waiting} login${s.waiting === 1 ? " is" : "s are"} waiting to be saved. Open your vault to finish.`;
  }
});
