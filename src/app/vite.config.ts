// `process` is Node's, available because this file runs in Vite's own process.
// Declared rather than pulling in @types/node, which would put Node globals in
// scope for the whole app — a browser bundle has no business seeing them.
declare const process: { env: Record<string, string | undefined> };

import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";

/**
 * Production Content-Security-Policy, injected at build time only.
 * The dev server needs inline scripts for hot reload, so it runs without one.
 *
 * `frame-ancestors` cannot be set from a <meta> tag; the production host must also
 * send it (and this same policy) as real HTTP headers.
 */
/**
 * The browser-extension, phone-app and desktop-app builds talk to the server by its full
 * address (VITE_API_BASE, set by scripts/build-extension.mjs and
 * src/mobile/scripts/build-web.mjs): allow that one origin, and only in those
 * builds. The website keeps `connect-src 'self'`.
 */
function connectSrc(mode: string): string {
  const base = process.env.VITE_API_BASE ?? "";
  if ((mode !== "extension" && mode !== "mobile" && mode !== "desktop") || !/^https?:\/\//.test(base)) return "connect-src 'self'";
  return `connect-src 'self' ${new URL(base).origin}`;
}

const cspFor = (mode: string) => [
  "default-src 'none'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "worker-src 'self'",
  connectSrc(mode),
  "style-src 'self'",
  // blob: is required for the in-app document viewer; the bytes come from the
  // worker, never from the network. No remote origin is permitted anywhere.
  "img-src 'self' data: blob:",
  "media-src 'self' blob:",
  "frame-src blob:",
  "font-src 'self'",
  // The installable-app description (manifest.webmanifest).
  "manifest-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
];

function productionCsp(mode: string): Plugin {
  return {
    name: "sns-vault-csp",
    apply: "build",
    transformIndexHtml(html) {
      return html.replace(
        "<!-- CSP -->",
        `<meta http-equiv="Content-Security-Policy" content="${cspFor(mode).join("; ")}" />`,
      );
    },
  };
}

export default defineConfig(({ mode }) => ({
  plugins: [react(), productionCsp(mode)],
  worker: { format: "es" },
  build: {
    target: "es2022",
    sourcemap: false,
    // The extension build adds its hidden background page (keepalive.html).
    rollupOptions: mode === "extension" ? { input: { main: "index.html", keepalive: "keepalive.html" } } : undefined,
  },
  server: {
    port: 5173,
    strictPort: true,
    // The API is served under the app's own origin. That keeps the session
    // cookie same-site, keeps `connect-src 'self'` honest, and matches the
    // production topology where a reverse proxy sits in front of both.
    proxy: {
      "/api": {
        // SNS_API_TARGET exists so the adversarial proxy (server/adversary.mjs)
        // can be put in this path during an integrity exercise. It is a
        // development-only escape hatch; the production build has no proxy at
        // all, because a reverse proxy in front of both does this job.
        target: process.env.SNS_API_TARGET ?? "http://127.0.0.1:8787",
        changeOrigin: false,
        rewrite: (path) => path.replace(/^\/api/, ""),
      },
    },
  },
}));
