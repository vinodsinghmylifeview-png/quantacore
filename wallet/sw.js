const CACHE = 'qcr-wallet-v1';
const ASSETS = [
  '/wallet/',
  '/wallet/index.html',
  '/wallet/manifest.webmanifest',
  '/logo.svg'
];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(ASSETS)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  if (url.pathname.startsWith('/api/')) return; // Always hit live network for balances & tx submit
  e.respondWith(
    fetch(e.request).catch(() => caches.match(e.request))
  );
});
