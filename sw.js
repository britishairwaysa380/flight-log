// FlightDeck service worker: makes the site installable as an app and keeps a
// copy of the page for offline launches. Always tries the network first, so
// updates show up right away; nothing from Supabase or other APIs is cached.
const CACHE = 'flightdeck-v2';

self.addEventListener('install', (e) => { self.skipWaiting(); });

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET') return;
  // Page loads: network first, fall back to the last copy when offline
  if (req.mode === 'navigate') {
    e.respondWith(
      fetch(req)
        .then((res) => {
          const copy = res.clone();
          caches.open(CACHE).then((c) => c.put('./', copy)).catch(() => {});
          return res;
        })
        .catch(() => caches.match('./'))
    );
  }
  // Everything else goes straight to the network as normal
});
