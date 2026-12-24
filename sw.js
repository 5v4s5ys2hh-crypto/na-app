const V='na-v1',CORE=['./','index.html','app.css','app.js','config.js','manifest.webmanifest','fonts/inter.woff2','fonts/instrument-serif.woff2','fonts/instrument-serif-italic.woff2','fonts/plex-arabic-400.woff2','fonts/plex-arabic-600.woff2','icons/180.png','icons/192.png','icons/512.png'];
self.addEventListener('install',e=>e.waitUntil(caches.open(V).then(c=>c.addAll(CORE.map(u=>new Request(u,{cache:'reload'})))).then(()=>self.skipWaiting())));
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x.startsWith('na-v')&&x!==V).map(x=>caches.delete(x)))).then(()=>self.clients.claim())));
self.addEventListener('fetch',e=>{const u=new URL(e.request.url);if(e.request.method!=='GET'||u.origin!==location.origin)return;
  e.respondWith(caches.open(V).then(c=>c.match(e.request,{ignoreSearch:true}).then(r=>r||fetch(e.request))))});
self.addEventListener('push',e=>{let d={};try{d=e.data.json()}catch(x){}
  e.waitUntil(self.registration.showNotification(d.title||'NA Collective SA',{body:d.body||'',tag:d.tag,icon:'icons/192.png',data:{go:d.go||'home'}}))});
self.addEventListener('notificationclick',e=>{e.notification.close();const go=(e.notification.data||{}).go||'home';
  e.waitUntil(self.clients.matchAll({type:'window',includeUncontrolled:true}).then(l=>{for(const c of l){c.postMessage({go});return c.focus()}return self.clients.openWindow('./#'+go)}))});
