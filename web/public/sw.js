// Olho de Zeus PWA Service Worker
// Caches only immutable/static shell assets; never caches /api/ or authenticated responses.
const CACHE_NAME = "olho-de-zeus-pwa-v4";
const PRECACHE_URLS = [
  "/manifest.json",
  "/favicon.ico",
  "/logo.png",
  "/olho-de-zeus-banner.png",
  "/icon-192.png",
  "/icon-512.png",
  "/icon-maskable-512.png",
  "/apple-touch-icon.png",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then((cache) => cache.addAll(PRECACHE_URLS))
      .catch(() => undefined)
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener("fetch", (event) => {
  const { request } = event;
  if (request.method !== "GET") return;

  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;

  // Never intercept API, event streams, or dynamic proxy calls
  if (url.pathname.startsWith("/api/")) return;

  // Immutable Next.js chunks & icons: cache-first
  if (
    url.pathname.startsWith("/_next/static/") ||
    url.pathname.endsWith(".png") ||
    url.pathname.endsWith(".svg") ||
    url.pathname === "/manifest.json"
  ) {
    event.respondWith(
      caches.match(request).then(
        (cached) =>
          cached ||
          fetch(request).then((resp) => {
            if (resp && resp.status === 200) {
              const clone = resp.clone();
              caches.open(CACHE_NAME).then((c) => c.put(request, clone));
            }
            return resp;
          }),
      ),
    );
    return;
  }

  // Navigation requests: network-first with friendly offline notice
  if (request.mode === "navigate") {
    event.respondWith(
      fetch(request).catch(
        () =>
          new Response(
            `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Olho de Zeus — Offline</title><style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#040806;color:#e6f7ec;font-family:system-ui,sans-serif;padding:24px;text-align:center}.card{max-width:400px;border:1px solid rgba(0,255,102,.3);background:#09120d;border-radius:16px;padding:28px}.logo{width:84px;height:84px;border-radius:16px;object-fit:cover;border:1px solid rgba(0,255,102,.45);margin-bottom:12px}h1{color:#00ff66;font-size:20px;margin:0 0 8px}p{color:#7ca88d;font-size:14px;line-height:1.5;margin:0 0 18px}button{background:#00ff66;color:#031a0c;border:0;border-radius:10px;padding:10px 18px;font-weight:700;cursor:pointer}</style></head><body><div class="card"><img class="logo" src="/logo.png" alt="Olho de Zeus"/><h1>Olho de Zeus</h1><p>Sem conexão com o servidor no momento. Verifique se o console está ativo e tente novamente.</p><button onclick="location.reload()">Tentar novamente</button></div></body></html>`,
            { status: 503, headers: { "Content-Type": "text/html; charset=utf-8" } },
          ),
      ),
    );
  }
});
