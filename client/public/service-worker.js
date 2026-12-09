// Self-removing service worker. An old version of this site registered a
// cache-first worker; browsers that still have it must be able to fetch this
// file at this exact path (/service-worker.js) so it can replace and remove it.
// Do not delete or move this file, and do not add a fetch handler.
self.addEventListener("install", () => {
  self.skipWaiting();
});

self.addEventListener("activate", event => {
  event.waitUntil(
    (async () => {
      const keys = await caches.keys();
      await Promise.all(keys.map(key => caches.delete(key)));
      await self.registration.unregister();
      const clients = await self.clients.matchAll({ type: "window" });
      for (const client of clients) {
        try {
          await client.navigate(client.url);
        } catch (_err) {
          // ignore per-client errors
        }
      }
    })(),
  );
});
