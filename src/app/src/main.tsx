import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import "./styles.css";
import { inExtension } from "./vault/extension-bridge";
import { applyTheme, loadTheme } from "./vault/settings";

// Before the first render, so a pinned theme never flashes the other one.
applyTheme(loadTheme());

// In the browser extension, its "save this login?" questions are answered by
// the hidden background page (keepalive.ts), not by this tab.

const root = document.getElementById("root");
if (!root) throw new Error("missing #root");

createRoot(root).render(
  <StrictMode>
    <App />
  </StrictMode>,
);

// The installed app opens offline: register the service worker (production
// builds only — in development it would cache files that are still changing).
// The extension ships its files inside itself, so it needs no service worker.
if (import.meta.env.PROD && !inExtension && "serviceWorker" in navigator && window.isSecureContext) {
  window.addEventListener("load", () => {
    navigator.serviceWorker.register("/sw.js", { scope: "/" }).catch(() => {
      /* the app still works; it just won't open offline */
    });
  });
}
