// NA app server, version 1. Runs on your own free Cloudflare account.
// It keeps the shared data for the two phones, the files, and sends the notifications. No AI.
// What it needs (Settings of this Worker):
//   Binding  DB            a D1 database
//   Secret   CODE_<name>   a private code, 12 letters or more. <name> is the first name shown in the app
//   Secret   CODE_<name>   the same for the second person
//   Cron     */5 * * * *   for reminders and the daily motivating notification
const APP='https://5v4s5ys2hh-crypto.github.io';
const enc=s=>new TextEncoder().encode(s);
const b64u=b=>{b=new Uint8Array(b);let s='';for(const x of b)s+=String.fromCharCode(x);return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')};
const unb=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
const cat=(...a)=>{const o=new Uint8Array(a.reduce((n,x)=>n+x.length,0));let i=0;for(const x of a){o.set(x,i);i+=x.length}return o};
const sha=async s=>b64u(await crypto.subtle.digest('SHA-256',enc(s)));
const people=env=>Object.keys(env).filter(k=>/^CODE_\w+$/.test(k)&&typeof env[k]==='string').map(k=>k.slice(5)).sort();
let made=false;
async function setup(env){
  if(made)return;
  await env.DB.batch([
    "CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY,v)",
    "CREATE TABLE IF NOT EXISTS cell(id TEXT,fld TEXT,val TEXT,who TEXT,at INTEGER,seq INTEGER,PRIMARY KEY(id,fld)) WITHOUT ROWID",
    "CREATE INDEX IF NOT EXISTS cell_seq ON cell(seq)",
    "CREATE TABLE IF NOT EXISTS old(id TEXT,fld TEXT,val TEXT,who TEXT,at INTEGER,saved INTEGER)",
    "CREATE INDEX IF NOT EXISTS old_id ON old(id)",
    "CREATE TABLE IF NOT EXISTS file(id TEXT,n INTEGER,total INTEGER,name TEXT,type TEXT,size INTEGER,data TEXT,who TEXT,PRIMARY KEY(id,n))",
    "CREATE TABLE IF NOT EXISTS push(endpoint TEXT PRIMARY KEY,who TEXT,p256dh TEXT,auth TEXT,adds INTEGER,boost INTEGER,lang TEXT)",
    "CREATE TABLE IF NOT EXISTS bad(k TEXT PRIMARY KEY,n INTEGER)",
    "INSERT OR IGNORE INTO meta VALUES('seq',1)"].map(q=>env.DB.prepare(q)));
  made=true}
// ---- who is asking
async function whoIs(env,code,ip){
  const k=await sha(ip+new Date().toISOString().slice(0,13)),b=await env.DB.prepare('SELECT n FROM bad WHERE k=?').bind(k).first();
  if(b&&b.n>=20)return{wait:true};
  const h=await sha(String(code||''));
  for(const p of people(env))if(env['CODE_'+p].trim().length>=12&&await sha(env['CODE_'+p].trim())===h)return{who:p};
  await env.DB.prepare('INSERT INTO bad VALUES(?,1) ON CONFLICT(k) DO UPDATE SET n=n+1').bind(k).run();return{}}
// ---- notifications (standard web push, encrypted for one phone)
async function vapid(env){
  let r=await env.DB.prepare("SELECT v FROM meta WHERE k='vapid'").first();
  if(!r){const k=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
    const j=await crypto.subtle.exportKey('jwk',k.privateKey),p=b64u(await crypto.subtle.exportKey('raw',k.publicKey));
    await env.DB.prepare("INSERT OR IGNORE INTO meta VALUES('vapid',?)").bind(JSON.stringify({j,p})).run();
    r=await env.DB.prepare("SELECT v FROM meta WHERE k='vapid'").first()}
  return JSON.parse(r.v)}
async function seal(sub,text){
  const ua=unb(sub.p256dh),auth=unb(sub.auth),salt=crypto.getRandomValues(new Uint8Array(16));
  const me=await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'},true,['deriveBits']),pub=new Uint8Array(await crypto.subtle.exportKey('raw',me.publicKey));
  const uk=await crypto.subtle.importKey('raw',ua,{name:'ECDH',namedCurve:'P-256'},false,[]);
  const ss=await crypto.subtle.deriveBits({name:'ECDH',public:uk},me.privateKey,256);
  const hk=async(ikm,s,info,n)=>new Uint8Array(await crypto.subtle.deriveBits({name:'HKDF',hash:'SHA-256',salt:s,info},await crypto.subtle.importKey('raw',ikm,'HKDF',false,['deriveBits']),n*8));
  const ikm=await hk(ss,auth,cat(enc('WebPush: info\0'),ua,pub),32),cek=await hk(ikm,salt,enc('Content-Encoding: aes128gcm\0'),16),iv=await hk(ikm,salt,enc('Content-Encoding: nonce\0'),12);
  const key=await crypto.subtle.importKey('raw',cek,'AES-GCM',false,['encrypt']),ct=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv},key,cat(enc(text),new Uint8Array([2]))));
  return cat(salt,new Uint8Array([0,0,16,0,65]),pub,ct)}
async function sendPush(env,subs,make){
  if(!subs.length)return[];const v=await vapid(env),key=await crypto.subtle.importKey('jwk',v.j,{name:'ECDSA',namedCurve:'P-256'},false,['sign']);
  return Promise.all(subs.slice(0,20).map(async s=>{try{
    const h=b64u(enc('{"typ":"JWT","alg":"ES256"}')),p=b64u(enc(JSON.stringify({aud:new URL(s.endpoint).origin,exp:Math.floor(Date.now()/1000)+43200,sub:env.ALLOW_ORIGIN||APP})));
    const sig=b64u(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key,enc(h+'.'+p)));
    const r=await fetch(s.endpoint,{method:'POST',headers:{Authorization:`vapid t=${h}.${p}.${sig}, k=${v.p}`,'Content-Encoding':'aes128gcm','Content-Type':'application/octet-stream',TTL:'86400',Urgency:'high'},body:await seal(s,JSON.stringify(make(s)))});
    if(r.status===404||r.status===410)await env.DB.prepare('DELETE FROM push WHERE endpoint=?').bind(s.endpoint).run();
    return r.status}catch(e){return 0}}))}
const subsOf=async(env,sql,...a)=>(await env.DB.prepare('SELECT * FROM push WHERE '+sql).bind(...a).all()).results;
// ---- the shared data. One row for each field, so two people can change two things at once.
async function sync(env,ctx,who,b){
  const now=Date.now(),ops=(Array.isArray(b.ops)?b.ops:[]).slice(0,300).filter(o=>Array.isArray(o)&&/^[\w-]{1,60}$/.test(o[0])&&/^[\w-]{1,40}$/.test(o[1])&&typeof o[2]==='string'&&o[2].length<200000).map(o=>[o[0],o[1],o[2],Math.min(+o[3]||0,now)]);
  if(ops.length){
    const J=JSON.stringify(ops),D=q=>env.DB.prepare(q),X="json_extract(j.value,'$[0]')",F="json_extract(j.value,'$[1]')",V="json_extract(j.value,'$[2]')",A="json_extract(j.value,'$[3]')";
    const r=await env.DB.batch([
      D("UPDATE meta SET v=v+1 WHERE k='seq'"),
      D(`INSERT INTO old SELECT c.id,c.fld,c.val,c.who,c.at,?2 FROM json_each(?1) j JOIN cell c ON c.id=${X} AND c.fld=${F} WHERE c.val<>${V} AND c.at<=${A} AND c.fld<>'read'`).bind(J,now),
      D(`INSERT INTO old SELECT c.id,c.fld,${V},?3,${A},?2 FROM json_each(?1) j JOIN cell c ON c.id=${X} AND c.fld=${F} WHERE c.val<>${V} AND c.at>${A} AND ${A}>1 AND c.fld<>'read'`).bind(J,now,who),
      D(`INSERT INTO cell(id,fld,val,who,at,seq) SELECT ${X},${F},${V},?2,${A},(SELECT v FROM meta WHERE k='seq') FROM json_each(?1) j WHERE true ON CONFLICT(id,fld) DO UPDATE SET val=excluded.val,who=excluded.who,at=excluded.at,seq=excluded.seq WHERE excluded.at>=cell.at AND excluded.val<>cell.val RETURNING id,fld`).bind(J,who)]);
    const fresh=r[3].results.filter(x=>x.fld==='k'&&/^[me]_/.test(x.id)).map(x=>x.id);
    if(fresh.length&&fresh.length<6)ctx.waitUntil((async()=>{
      const all=await subsOf(env,'who<>?',who);if(!all.length)return;
      const quiet={};for(const r of (await env.DB.prepare("SELECT id,val FROM cell WHERE fld='mute' AND id LIKE 'u\\_%' ESCAPE '\\'").all()).results)quiet[r.id.slice(2)]=JSON.parse(r.val)||[];
      for(const id of fresh){const g=f=>{const o=ops.find(o=>o[0]===id&&o[1]===f);return o?JSON.parse(o[2]):''};
        const to=g('go')||'home/'+(g('ch')||'general'),text=String(g('text')),subs=all.filter(s=>text.toLowerCase().includes('@'+s.who.toLowerCase())||(s.adds&&!(quiet[s.who]||[]).includes(g('ch'))));
        await sendPush(env,subs,s=>({title:who,body:String(id[0]==='e'?(s.lang==='ar'&&g('ar'))||g('en'):g('text')||(s.lang==='ar'?'أرسل ملف':'Sent a file')).slice(0,240),go:to,tag:id}))}})())}
  const act={};if(b.vis)await env.DB.prepare('INSERT INTO meta VALUES(?1,?2) ON CONFLICT(k) DO UPDATE SET v=?2 WHERE CAST(v AS INTEGER)<?2-60000').bind('on:'+who,now).run();
  for(const r of (await env.DB.prepare("SELECT k,v FROM meta WHERE k IN(SELECT 'on:'||value FROM json_each(?))").bind(JSON.stringify(people(env))).all()).results)act[r.k.slice(3)]=+r.v;
  const L=1500,rows=(await env.DB.prepare('SELECT id,fld,val,who,at,seq FROM cell WHERE seq>? ORDER BY seq,id,fld LIMIT ?').bind(+b.since||0,L).all()).results;
  let more=rows.length===L;if(more){const l=rows[L-1].seq;while(rows.length&&rows[rows.length-1].seq===l)rows.pop()}
  return{me:who,people:people(env),act,now,seq:rows.length?rows[rows.length-1].seq:+b.since||0,more,rows:rows.map(r=>[r.id,r.fld,r.val,r.who,r.at])}}
async function files(env,who,b){
  const id=String(b.id||'');
  if(b.a==='have')return{ids:(await env.DB.prepare('SELECT id FROM file GROUP BY id HAVING COUNT(*)=MAX(total)').all()).results.map(r=>r.id)};
  if(!/^[\w-]{1,60}$/.test(id))return{error:'bad'};
  if(b.a==='put'){const n=+b.n,t=+b.total;if(!(n>=0&&n<t&&t<=45)||typeof b.data!=='string'||b.data.length>850000)return{error:'big'};
    await env.DB.prepare('INSERT OR REPLACE INTO file VALUES(?,?,?,?,?,?,?,?)').bind(id,n,t,String(b.name||'').slice(0,200),String(b.type||'').slice(0,100),+b.size||0,b.data,who).run();return{ok:1}}
  const r=await env.DB.prepare('SELECT * FROM file WHERE id=? AND n=?').bind(id,+b.n||0).first();return r?{data:r.data,total:r.total,name:r.name,type:r.type,size:r.size}:{error:'none'}}
// ---- one motivating line a day, at a different time each day between 10:00 and 20:00 in Riyadh
const LINES=[["One good message can fill a table. Send one today.","رسالة وحدة ممكن تملا طاولة. أرسلها اليوم."],["Twelve chairs. Start with one name.","اثنعشر كرسي. ابدأ باسم واحد."],["Someone in Riyadh is opening a place soon. Go say hello.","فيه أحد بيفتح مكان بالرياض قريب. مر سلّم عليه."],["The curtain opens for the one who knocks.","الستارة تنفتح للي يدق الباب."],["Ask for the date. The best evenings start with a date.","اطلب الموعد. أحلى الليالي تبدأ بموعد."],["Ten quiet minutes on one brand today. That is enough.","عشر دقايق على علامة وحدة اليوم. تكفي."],["You already know how to host. Tell one person.","الاستضافة شغلكم. قل لشخص واحد اليوم."],["A short follow-up beats a perfect new pitch.","متابعة قصيرة أحسن من عرض جديد كامل."],["Your next client may already be in your phone.","عميلك الجاي يمكن رقمه عندك."],["Post it, then talk to three people who liked it.","انشر، وبعدها كلم ثلاثة أعجبهم المنشور."],["Say the price once, then stay quiet.","قل السعر مرة، واسكت."],["Two of you, one table. Keep going.","اثنين وطاولة وحدة. كملوا."],["Visit one new place this week and notice one real thing.","زر مكان جديد هالأسبوع ولاحظ شي واحد حقيقي."],["Small job, done beautifully. That is how the next one arrives.","شغل صغير ومتقن. كذا يجي اللي بعده."],["Ask a past client for one sentence.","اطلب من عميل سابق جملة وحدة."],["A no today can be a table after Eid. Write it down kindly.","لا اليوم ممكن تصير طاولة بعد العيد. سجلها."]];
const num=s=>{let h=7;for(const c of s)h=Math.imul(h^c.charCodeAt(0),0x5bd1e995)>>>0;h^=h>>>13;h=Math.imul(h,0x5bd1e995)>>>0;return(h^h>>>15)>>>0};
async function boost(env,who,day,t){
  const c=(await env.DB.prepare("SELECT id,fld,val FROM cell WHERE fld IN('next','st','day','del','title') AND (id LIKE 'c\\_%' ESCAPE '\\' OR id LIKE 'p\\_%' ESCAPE '\\')").all()).results,m={};
  for(const r of c)(m[r.id]=m[r.id]||{})[r.fld]=JSON.parse(r.val);
  const a=Object.entries(m).filter(([,x])=>!x.del),due=a.filter(([i,x])=>i[0]==='c'&&x.next&&x.next<=day&&!['won','no'].includes(x.st)).length,post=a.find(([i,x])=>i[0]==='p'&&x.day===day&&x.st==='plan');
  const l=LINES[num(day+who)%LINES.length],ar=t==='ar';let s=l[ar?1:0];
  if(due)s+=ar?` المتابعات اليوم: ${due}.`:` ${due} ${due===1?'follow-up is':'follow-ups are'} due.`;
  if(post)s+=ar?` منشور اليوم: ${post[1].title}.`:` Today's post: ${post[1].title}.`;
  return{title:'NA Collective SA',body:s,go:due?'clients':post?'social/'+post[0]:'home',tag:'boost'}}
async function daily(env,at){
  const r=new Date(at+3*36e5),day=r.toISOString().slice(0,10),min=r.getUTCHours()*60+r.getUTCMinutes();
  for(const who of people(env)){
    if(min<600+num(who+day)%600||min>=1230)continue;
    const k='boost:'+who,old=await env.DB.prepare('SELECT v FROM meta WHERE k=?').bind(k).first();if(old&&old.v===day)continue;
    await env.DB.prepare('INSERT INTO meta VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').bind(k,day).run();
    const subs=await subsOf(env,'who=? AND boost=1',who);if(!subs.length)continue;
    const T={en:await boost(env,who,day,'en'),ar:await boost(env,who,day,'ar')};await sendPush(env,subs,s=>T[s.lang==='ar'?'ar':'en'])}}

// ---- reminders set inside the app
async function reminders(env,at){
  const c=(await env.DB.prepare("SELECT id,fld,val FROM cell WHERE id LIKE 'r\\_%' ESCAPE '\\'").all()).results,m={};
  for(const r of c)(m[r.id]=m[r.id]||{})[r.fld]=JSON.parse(r.val);
  const due=Object.entries(m).filter(([,x])=>x.k==='rem'&&!x.done&&!x.del&&x.when<=at).slice(0,10);
  for(const [id,x] of due){
    await env.DB.batch([env.DB.prepare("UPDATE meta SET v=v+1 WHERE k='seq'"),env.DB.prepare("INSERT INTO cell(id,fld,val,who,at,seq) VALUES(?,'done','1',?,?,(SELECT v FROM meta WHERE k='seq')) ON CONFLICT(id,fld) DO UPDATE SET val='1',at=excluded.at,seq=excluded.seq").bind(id,x.for,at)]);
    await sendPush(env,await subsOf(env,'who=?',x.for),s=>({title:s.lang==='ar'?'تذكير':'Reminder',body:String(x.text||'').slice(0,240),go:x.go||'home',tag:id}))}}

export default{
  async fetch(req,env,ctx){
    const o=req.headers.get('origin')||'',ok=[APP,env.ALLOW_ORIGIN].includes(o),h={'content-type':'application/json','cache-control':'no-store',vary:'origin',...(ok?{'access-control-allow-origin':o}:{})},J=(x,s)=>new Response(JSON.stringify(x),{status:s||200,headers:h});
    if(!env.DB)return J({error:'nodb',say:'Add the D1 database to this Worker with the name DB.'},req.method==='GET'?200:503);
    try{
      await setup(env);
      const ps=people(env),short=ps.filter(p=>env['CODE_'+p].trim().length<12);
      if(req.method==='GET')return J({app:'NA app server',version:1,database:'ready',people:ps.length,say:short.length?'A code is shorter than 12 letters. Make it longer.':ps.length<2?'Add the two codes: CODE_ and the first name of each person.':'Ready. Open the app and sign in.'});
      if(req.method!=='POST')return J({error:'method'},405);
      if(o&&!ok)return J({error:'origin'},403);
      const t=await req.text();if(t.length>2e6)return J({error:'big'},413);
      let b;try{b=JSON.parse(t)}catch(e){return J({error:'bad'},400)}
      const w=await whoIs(env,b.code,req.headers.get('cf-connecting-ip')||'');
      if(w.wait)return J({error:'wait'},429);if(!w.who)return J({error:'code',short:short.length},401);const who=w.who;
      if(b.a==='sync')return J(await sync(env,ctx,who,b));
      if(['put','get','have'].includes(b.a))return J(await files(env,who,b));
      if(b.a==='old')return J({rows:(await env.DB.prepare('SELECT fld,val,who,at FROM old WHERE id=? ORDER BY saved DESC LIMIT 60').bind(String(b.id)).all()).results});
      if(b.a==='key')return J({key:(await vapid(env)).p});
      if(b.a==='on'){const s=b.sub||{};let u;try{u=new URL(s.endpoint)}catch(e){return J({error:'bad'},400)}
        if(u.protocol!=='https:'&&!env.TEST)return J({error:'bad'},400);
        await env.DB.prepare('INSERT OR REPLACE INTO push VALUES(?,?,?,?,?,?,?)').bind(s.endpoint,who,s.keys.p256dh,s.keys.auth,b.adds?1:0,b.boost?1:0,b.lang==='ar'?'ar':'en').run();return J({ok:1})}
      if(b.a==='off'){await env.DB.prepare('DELETE FROM push WHERE endpoint=? AND who=?').bind(String(b.endpoint),who).run();return J({ok:1})}
      if(b.a==='test'){const d=new Date(Date.now()+3*36e5).toISOString().slice(0,10),T=await boost(env,who,d,b.lang);return J({sent:await sendPush(env,await subsOf(env,'who=? AND endpoint=?',who,String(b.endpoint)),()=>T)})}
      return J({error:'unknown'},400)
    }catch(e){return J({error:'server',say:String(e&&e.message||e).slice(0,200)},500)}},
  async scheduled(c,env){if(env.DB){await setup(env);const t=c.scheduledTime||Date.now();await reminders(env,t);await daily(env,t)}}};
