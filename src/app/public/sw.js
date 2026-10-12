// SNS Vault service worker: lets the installed app open with no connection.
//
// What it caches is the app itself — the page, its scripts, styles, the
// WebAssembly core and icons. It never caches the API (/api/), so nothing from
// the server, encrypted or not, is kept by it; the vault's own data stays where
// it always was, in the browser's encrypted storage.
//
// Updates: the page (index.html) is fetched from the network first, so a new
// release is picked up as soon as the device is online; the cached copy is used
// only when the network is unreachable. Hashed assets never change once
// published, so they are served from cache.

const CACHE = "sns-vault-app-v3";
const SHELL = ["/", "/manifest.webmanifest", "/icon-192.png", "/icon-512.png", "/favicon-32.png"];

// The first visit loads the app before this worker is in control, so its files
// would never pass through the fetch handler. Find them instead: start from the
// page and follow every /assets/ reference through the scripts and styles (the
// app script names the vault worker, the worker names the WebAssembly core).
const ASSET_REF = /\/?assets\/[\w.-]+\.(?:js|mjs|css|wasm|woff2?|png|svg)/g;
const TEXT_ASSET = /\.(?:js|mjs|css)$/;

async function precacheApp(cache) {
  await cache.addAll(SHELL);
  const seen = new Set();
  const queue = ["/"];
  while (queue.length) {
    const path = queue.shift();
    const res = await cache.match(path);
    if (!res) continue;
    const text = await res.clone().text();
    for (const ref of text.match(ASSET_REF) ?? []) {
      const p = "/" + ref.replace(/^\//, "");
      if (seen.has(p)) continue;
      seen.add(p);
      await cache.add(p);
      if (TEXT_ASSET.test(p)) queue.push(p);
    }
  }
}

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(CACHE)
      .then(precacheApp)
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  // Never the API: no server response is ever stored here.
  if (url.pathname.startsWith("/api/")) return;

  // The page itself: network first, so updates arrive; cache only when offline.
  if (req.mode === "navigate" || url.pathname === "/" || url.pathname === "/index.html") {
    event.respondWith(
      fetch(req)
        .then((res) => {
          if (res.ok) caches.open(CACHE).then((c) => c.put("/", res.clone()));
          return res;
        })
        .catch(() => caches.match("/", { ignoreVary: true }).then((r) => r ?? Response.error())),
    );
    return;
  }

  // Hashed, immutable assets: cache first.
  if (url.pathname.startsWith("/assets/")) {
    event.respondWith(
      // ignoreVary: the page asks for its script and styles with `crossorigin`,
      // while the copies cached at install were fetched without it.
      caches.match(req, { ignoreVary: true }).then(
        (hit) =>
          hit ??
          fetch(req).then((res) => {
            if (res.ok) caches.open(CACHE).then((c) => c.put(req, res.clone()));
            return res;
          }),
      ),
    );
  }
});
