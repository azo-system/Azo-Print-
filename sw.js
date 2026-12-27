/* AZO Stempelkarte v109 – Service Worker (Web Push + Home-Screen-App).
   Bewusst KEIN Cache: keine Seiten, keine Kartendaten, keine Shop-Daten.
   Stempelstand/Broadcast/Winback kommen immer frisch vom Server, damit
   Cache nie fremde oder veraltete Karten zeigt. Alte Caches frueherer
   Versionen werden bei Aktivierung geloescht. Der SW macht nur
   Push-Anzeige und Klick-Navigation auf die eigene Karte. */
"use strict";

self.addEventListener("install", (event) => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener("activate", (event) => {
  event.waitUntil((async () => {
    try {
      const keys = await caches.keys();
      await Promise.all(keys.map((k) => caches.delete(k)));
    } catch (_) { /* kein Cache ist der Normalfall */ }
    await self.clients.claim();
  })());
});

/* Nur eigene Kartenziele mit gueltigem Shop, keine Zusatzparameter
   (kein card/id/token in Push-Links). */
function validPushUrl(value) {
  if (typeof value !== "string") return null;
  const m = /^\.\/(karte|index)\.html\?shop=([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:&v=[0-9]{1,4})?$/.exec(value);
  return m ? { url: value, shop: m[2] } : null;
}

self.addEventListener("push", (event) => {
  let data = {};
  try { data = event.data ? event.data.json() : {}; } catch (_) { data = {}; }
  const title = String(data.title || "Deine Stempelkarte").slice(0, 80);
  const body = String(data.body || "Es gibt Neuigkeiten bei deinem Laden.").slice(0, 240);
  const target = validPushUrl(data.url) || { url: "./karte.html", shop: "" };
  const rawTag = typeof data.tag === "string" ? data.tag.replace(/[^A-Za-z0-9_-]/g, "").slice(0, 40) : "push";
  const options = {
    body,
    icon: "icon.svg",
    badge: "icon.svg",
    /* Tag pro Shop isolieren: Shops ersetzen sich nicht gegenseitig. */
    tag: "azo-" + (target.shop || "karte") + "-" + (rawTag || "push"),
    renotify: false,
    data: { url: target.url, shop: target.shop },
  };
  event.waitUntil(self.registration.showNotification(title, options));
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const data = event.notification.data || {};
  const target = validPushUrl(data.url) || { url: "./karte.html", shop: "" };
  const targetUrl = new URL(target.url, self.registration.scope).toString();
  event.waitUntil((async () => {
    const wins = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    for (const win of wins) {
      try {
        const u = new URL(win.url);
        /* Nur Fenster derselben Karte/deselben Shops fokussieren;
           fremde oder andere Shop-Karten werden nicht umgeleitet. */
        if (u.origin === new URL(targetUrl).origin && /karte\.html$/.test(u.pathname) &&
            (u.searchParams.get("shop") || "") === target.shop) {
          await win.focus();
          return;
        }
      } catch (_) { /* weiter */ }
    }
    await self.clients.openWindow(targetUrl);
  })());
});

/* Subscription kann vom Browser erneuert werden: Seite informieren, damit
   sie die neue Subscription serverseitig speichert (Opt-in bleibt bestehen).
   Ohne offene Seite holt die Karte das beim naechsten Oeffnen nach. */
self.addEventListener("pushsubscriptionchange", (event) => {
  event.waitUntil((async () => {
    const wins = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    for (const win of wins) win.postMessage({ type: "azo-push-subscription-change" });
  })());
});
