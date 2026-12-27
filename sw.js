/* AZO Stempelkarte – Service Worker (Web Push + Home-Screen-App).
   Bewusst KEIN Offline-Cache der Seiten: Stempelstand/Broadcast/Winback
   muessen immer frisch vom Server kommen. Der SW macht nur Push-Anzeige
   und Klick-Navigation. iOS: Web Push geht nur in der installierten
   Web-App (iOS 16.4+, "Zum Home-Bildschirm"), nicht im Safari-Tab. */
"use strict";

self.addEventListener("install", (event) => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("push", (event) => {
  let data = {};
  try { data = event.data ? event.data.json() : {}; } catch (_) { data = {}; }
  const title = String(data.title || "Deine Stempelkarte").slice(0, 80);
  const body = String(data.body || "Es gibt Neuigkeiten bei deinem Laden.").slice(0, 240);
  // Nur relative Ziele innerhalb dieser App erlauben (keine fremden Links).
  let url = "./karte.html";
  if (typeof data.url === "string" && /^\.\/(karte|index)\.html(\?shop=[a-z0-9-]{1,63})?$/.test(data.url)) {
    url = data.url;
  }
  const options = {
    body,
    icon: "icon-192.png",
    badge: "icon-192.png",
    tag: typeof data.tag === "string" ? data.tag.slice(0, 64) : "azo-push",
    renotify: false,
    data: { url },
  };
  event.waitUntil(self.registration.showNotification(title, options));
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const target = new URL(
    (event.notification.data && event.notification.data.url) || "./karte.html",
    self.registration.scope,
  ).toString();
  event.waitUntil((async () => {
    const wins = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    for (const win of wins) {
      try {
        const u = new URL(win.url);
        if (u.origin === new URL(target).origin && /karte\.html$/.test(u.pathname)) {
          await win.focus();
          if ("navigate" in win) await win.navigate(target);
          return;
        }
      } catch (_) { /* weiter */ }
    }
    await self.clients.openWindow(target);
  })());
});

/* Subscription kann vom Browser erneuert werden: Seite informieren, damit
   sie die neue Subscription serverseitig speichert (Opt-in bleibt bestehen).
   Ohne offene Seite holt die Karte das beim naechsten Oeffnen nach
   (pushManager.getSubscription-Abgleich in karte.html). */
self.addEventListener("pushsubscriptionchange", (event) => {
  event.waitUntil((async () => {
    const wins = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    for (const win of wins) win.postMessage({ type: "azo-push-subscription-change" });
  })());
});
