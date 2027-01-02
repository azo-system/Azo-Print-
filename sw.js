/* AZO Stempelkarte v467 – Service Worker (Web Push + Home-Screen-App).
   Keine Kartendaten im Cache. Navigationen laufen network-first mit
   cache:"no-store", damit eine alte HTML-Version (z.B. generisches
   Manifest ohne ?shop) nie aus dem HTTP-Cache wiederkommt. Alte Caches
   frueherer Versionen werden bei Aktivierung geloescht. */
"use strict";
const AZO_SW_VERSION = "503";
const AZO_CACHE = "azo-shell-" + AZO_SW_VERSION;

self.addEventListener("install", (event) => {
  /* V503: alte SW-Caches (490/502/etc.) aktiv bereinigen */
  event.waitUntil((async () => {
    try {
      const keys = await caches.keys();
      await Promise.all(keys.filter((k) => k !== AZO_CACHE).map((k) => caches.delete(k)));
    } catch (_) {}
    await self.skipWaiting();
  })());
});

self.addEventListener("activate", (event) => {
  event.waitUntil((async () => {
    try {
      const keys = await caches.keys();
      await Promise.all(keys.filter((k) => k !== AZO_CACHE).map((k) => caches.delete(k)));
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
  const target = validPushUrl(data.url) || { url: "./karte.html?v=503", shop: "" };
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
  const target = validPushUrl(data.url) || { url: "./karte.html?v=503", shop: "" };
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


/* v134: App-Shell immer frisch vom Netz (GitHub Pages sendet max-age=600).
   Nur Navigationen, keine API-/Kartendaten, nichts wird gecacht. */
self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;
  let u; try { u = new URL(req.url); } catch (_) { return; }
  if (u.origin !== self.location.origin) return; /* Supabase/API nie anfassen */
  const fresh = req.mode === "navigate" || /\.(?:html|js|webmanifest)$/.test(u.pathname);
  if (!fresh) return;
  event.respondWith(fetch(req.url, { cache: "no-store", credentials: "same-origin" }).catch(() => fetch(req)));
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
