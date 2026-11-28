// Pulse service worker: caches ONLY the app shell (HTML, built JS/CSS/WASM,
// icons, manifest) so the installed app opens full-screen. It never caches
// or even intercepts /v1/ (API, WebSocket, keys, messages) or /dev paths;
// those always go straight to the network.
const CACHE = "pulse-shell-v1";
const SHELL = ["/", "/manifest.webmanifest", "/icons/icon-192.png", "/icons/icon-512.png", "/icons/apple-touch-icon.png"];

self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", (e) => {
  e.waitUntil(
    caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()),
  );
});

function isShell(url) {
  return url.pathname === "/" || url.pathname === "/index.html" || url.pathname === "/manifest.webmanifest" ||
    url.pathname.startsWith("/assets/") || url.pathname.startsWith("/icons/");
}

self.addEventListener("fetch", (e) => {
  const req = e.request;
  const url = new URL(req.url);
  if (req.method !== "GET" || url.origin !== self.location.origin) return;
  if (url.pathname.startsWith("/v1/") || url.pathname === "/v1") return; // never touch the API
  if (req.mode === "navigate") {
    // Network first (fresh app), the cached shell when offline.
    e.respondWith(fetch(req).catch(() => caches.match("/")));
    return;
  }
  if (!isShell(url)) return;
  e.respondWith(
    caches.match(req).then((hit) => hit || fetch(req).then((res) => {
      if (res.ok && res.type === "basic") {
        const copy = res.clone();
        void caches.open(CACHE).then((c) => c.put(req, copy));
      }
      return res;
    })),
  );
});
