/* DoorPass scanner service worker: network-first app page (so installed apps update),
   cache-first versioned assets, network-only API. DOORPASS_CACHE and DOORPASS_PRECACHE are
   prepended by the /doorpass/sw.js route. */
self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(DOORPASS_CACHE).then((c) => c.addAll(DOORPASS_PRECACHE)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) => Promise.all(keys.filter((k) => k.startsWith('doorpass-shell-') && k !== DOORPASS_CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});
self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin || url.pathname.startsWith('/doorpass/api/')) return; // API is never cached.
  const shellUrl = new URL(DOORPASS_PRECACHE[0], self.location.origin).href;
  if (req.mode === 'navigate') {
    if (url.pathname !== '/doorpass/scanner') return;
    // Network first: an online launch always gets the latest page; offline falls back to the cached shell.
    event.respondWith(
      fetch(req).then((res) => {
        if (res.ok) { const copy = res.clone(); caches.open(DOORPASS_CACHE).then((c) => c.put(shellUrl, copy)); }
        return res;
      }).catch(() => caches.match(shellUrl))
    );
    return;
  }
  const isShell = DOORPASS_PRECACHE.some((p) => new URL(p, self.location.origin).href === url.href);
  if (!isShell) return;
  event.respondWith(
    caches.match(req).then((hit) => hit || fetch(req).then((res) => {
      if (res.ok) { const copy = res.clone(); caches.open(DOORPASS_CACHE).then((c) => c.put(req, copy)); }
      return res;
    }))
  );
});
