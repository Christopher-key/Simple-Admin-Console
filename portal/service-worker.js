"use strict";

// Deliberately no fetch handler, cache, stored proof, or message channel.
// Push is a generic prompt to open the console; payloads are never displayed.
self.addEventListener("install", event => event.waitUntil(self.skipWaiting()));

self.addEventListener("push", event => {
  event.waitUntil(self.registration.showNotification("Budget account requires review", {
    body: "Open Simple Admin Console to review an account notice.",
    tag: "budget-account-review"
  }));
});

self.addEventListener("notificationclick", event => {
  event.notification.close();
  const destination = new URL("/?view=accounts", self.location.origin).href;
  event.waitUntil((async () => {
    const windows = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    for (const client of windows) {
      if (new URL(client.url).origin !== self.location.origin) continue;
      // A new document discards any previous page proof. Focusing or clicking
      // this notification never establishes an administrator session.
      if ("navigate" in client) {
        try {
          const navigated = await client.navigate(destination);
          if (navigated) return await navigated.focus();
        } catch {
          // A closed or unavailable window must not prevent opening the console.
        }
      }
    }
    return self.clients.openWindow(destination);
  })());
});
