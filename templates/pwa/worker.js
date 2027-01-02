'use strict';
// TOTP.PRO {{ version }}

const pages = new Set([
{% for path in paths %}  '{{ path|escapejs }}',
{% endfor %}]);

// 离线提示随脚本安装，不预取页面，不保存用户访问过的地址或响应。
function offlinePage() {
  return new Response('{{ offline|escapejs }}', {
    status: 503,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
      'Cache-Control': 'no-store',
      'Referrer-Policy': 'no-referrer',
    },
  });
}

self.addEventListener('install', event => event.waitUntil(self.skipWaiting()));
self.addEventListener('activate', event => event.waitUntil(self.clients.claim()));

self.addEventListener('fetch', event => {
  const { request } = event;
  if (request.method !== 'GET' || request.mode !== 'navigate' || request.destination !== 'document') return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;
  // 仅归一化导航页编号，保留下载、面板及操作接口的原始行为。
  const path = url.pathname.replace(/\/\d+(-\d+)?\/$/, (_, asset) => asset ? '/0-0/' : '/0/')
    .replace(/\/\d+-(groups|requests|policy)\/$/, '/0-$1/');
  if (!pages.has(path)) return;

  // 保留请求本身和服务端的响应，包括登录跳转、权限提示和错误页面。
  event.respondWith(fetch(request).catch(offlinePage));
});
