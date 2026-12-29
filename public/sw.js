/* 365Vault Service Worker — Standards-compliant Web Push handler */
"use strict";

const DEFAULT_TITLE = "365Vault";
const DEFAULT_BODY = "Check your daily savings challenge progress.";
const DEFAULT_URL = "/?tab=notifications";
const VAULT_ICON =
  "data:image/svg+xml," +
  encodeURIComponent(
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 96">' +
      '<rect width="96" height="96" rx="22" fill="#0b1512"/>' +
      '<rect x="14" y="18" width="68" height="60" rx="12" fill="none" stroke="#10b981" stroke-width="6"/>' +
      '<circle cx="48" cy="48" r="14" fill="none" stroke="#34d399" stroke-width="6"/>' +
      '<path d="M48 34v-6M48 68v-6M34 48h-6M68 48h-6" stroke="#34d399" stroke-width="5" stroke-linecap="round"/>' +
    "</svg>"
  );

self.addEventListener("install", () => {
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("push", (event) => {
  let payload = {};
  if (event.data) {
    try {
      payload = event.data.json();
    } catch (_err) {
      payload = { body: event.data.text() };
    }
  }

  const title = typeof payload.title === "string" && payload.title.trim()
    ? payload.title.trim()
    : DEFAULT_TITLE;
  const body = typeof payload.body === "string" && payload.body.trim()
    ? payload.body.trim()
    : DEFAULT_BODY;
  const url = typeof payload.url === "string" && payload.url.startsWith("/")
    ? payload.url
    : DEFAULT_URL;
  const tag = typeof payload.tag === "string" && payload.tag.trim()
    ? payload.tag.trim()
    : typeof payload.category === "string" && payload.category.trim()
      ? `365vault-${payload.category.trim()}`
      : "365vault-notification";

  const options = {
    body,
    tag,
    renotify: false,
    icon: VAULT_ICON,
    badge: VAULT_ICON,
    data: {
      url,
      category: payload.category || "general",
    },
  };

  event.waitUntil(self.registration.showNotification(title, options));
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const data = event.notification.data || {};
  const targetPath = typeof data.url === "string" && data.url.startsWith("/")
    ? data.url
    : "/";
  const targetUrl = new URL(targetPath, self.location.origin).href;

  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((clientList) => {
      for (const client of clientList) {
        if (client.url.startsWith(self.location.origin) && "focus" in client) {
          if (client.url !== targetUrl && "navigate" in client) {
            return client.navigate(targetUrl).then((navigated) => {
              return (navigated || client).focus();
            });
          }
          return client.focus();
        }
      }
      if (self.clients.openWindow) {
        return self.clients.openWindow(targetUrl);
      }
      return undefined;
    })
  );
});
