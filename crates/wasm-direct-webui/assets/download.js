// 교시: "물론 감히 내 화면에 창 띄우지 마라고 했다."
// The browser consumes each stream once through its download manager.
const downloads=new Map();
self.addEventListener('install',event=>event.waitUntil(self.skipWaiting()));
self.addEventListener('activate',event=>event.waitUntil(self.clients.claim()));
self.addEventListener('message',event=>{
  const {url}=event.data;
  downloads.set(url,event.data);
  event.ports[0].postMessage(true);event.ports[0].close();
});
self.addEventListener('fetch',event=>{
  const download=downloads.get(event.request.url);if(!download)return;
  downloads.delete(event.request.url);
  const name=encodeURIComponent(download.name).replace(/['()*]/g,value=>`%${value.charCodeAt(0).toString(16).toUpperCase()}`);
  event.respondWith(new Response(download.readable,{headers:{
    'Content-Type':'application/octet-stream',
    ...(Number.isSafeInteger(download.size)?{'Content-Length':String(download.size)}:{}),
    'Content-Disposition':`attachment; filename*=UTF-8''${name}`,
    'Cache-Control':'no-store'
  }}));
});
