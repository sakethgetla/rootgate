// Minimal service worker so Chrome offers "Install app". It caches nothing:
// every load fetches the current page from the server, so updates show up
// immediately and a stale copy can never be served.
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', () => {});
