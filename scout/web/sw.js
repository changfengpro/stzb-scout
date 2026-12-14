'use strict';

const CACHE = 'fenghou-shell-v1';
const ROOT = new URL('./', self.location.href);
const SHELL = ['./', 'index.html', 'styles.css', 'app.js', 'manifest.webmanifest', 'icon.svg'];
const ALLOWED = new Set(SHELL.map(path => new URL(path, ROOT).href));

function staticRequest(url) {
  return new Request(url, {credentials: 'omit', cache: 'reload', redirect: 'error'});
}
self.addEventListener('install', event => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE);
    // Only immutable public shell documents are persisted, never API responses,
    // cookie-bearing requests, arbitrary navigation URLs, or query strings.
    await Promise.all([...ALLOWED].map(async url => {
      const response = await fetch(staticRequest(url));
      if (!response.ok || response.type !== 'basic') throw new Error('Shell unavailable');
      await cache.put(staticRequest(url), response);
    }));
    await self.skipWaiting();
  })());
});
self.addEventListener('activate', event => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(keys.filter(key => key.startsWith('fenghou-shell-') && key !== CACHE).map(key => caches.delete(key)));
    await self.clients.claim();
  })());
});
self.addEventListener('fetch', event => {
  const request = event.request;
  const url = new URL(request.url);
  if (request.method !== 'GET' || url.origin !== ROOT.origin) return;
  // No API/auth/subscription/token URL is intercepted, including offline.
  if (url.search || !ALLOWED.has(url.href)) return;
  event.respondWith((async () => {
    const cache = await caches.open(CACHE);
    const key = staticRequest(url.href);
    if (request.mode === 'navigate') {
      try {
        const response = await fetch(key);
        if (response.ok && response.type === 'basic') await cache.put(key, response.clone());
        return response;
      } catch {
        return await cache.match(key) || await cache.match(staticRequest(ROOT.href)) || Response.error();
      }
    }
    const cached = await cache.match(key);
    if (cached) return cached;
    const response = await fetch(key);
    if (response.ok && response.type === 'basic') await cache.put(key, response.clone());
    return response;
  })());
});
