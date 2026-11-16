// 교시: "물론 감히 내 화면에 창 띄우지 마라고 했다."
// The browser consumes each stream once through its download manager.
const downloads=new Map();
self.addEventListener('install',event=>event.waitUntil(self.skipWaiting()));
self.addEventListener('activate',event=>event.waitUntil(self.clients.claim()));
self.addEventListener('message',event=>{
  const {url}=event.data;
  // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
  const port=event.ports[0];
  downloads.set(url,{...event.data,port});
  port.postMessage({ready:true});
});
self.addEventListener('fetch',event=>{
  const download=downloads.get(event.request.url);if(!download)return;
  downloads.delete(event.request.url);
  const name=encodeURIComponent(download.name).replace(/['()*]/g,value=>`%${value.charCodeAt(0).toString(16).toUpperCase()}`);
  // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
  // Completion follows the browser's reads of the response body.
  const {readable,writable}=new TransformStream(undefined,undefined,{highWaterMark:0});
  const complete=value=>{download.port.postMessage(value);download.port.close();};
  event.waitUntil(download.readable.pipeTo(writable).then(()=>complete({complete:true}),error=>complete({error:String(error)})));
  event.respondWith(new Response(readable,{headers:{
    'Content-Type':'application/octet-stream',
    ...(Number.isSafeInteger(download.size)?{'Content-Length':String(download.size)}:{}),
    'Content-Disposition':`attachment; filename*=UTF-8''${name}`,
    'Cache-Control':'no-store'
  }}));
});
