const ACC_HATS=['none','crown','kasa','oni','cat','kabuto','halo','flower'],ACC_TRAILS=['none','sparks','petals','flames','stars','rainbow'],ACC_WINS=['dance','victory','spin','jump'];
const hexOk=c=>typeof c==='string'&&/^#[0-9a-fA-F]{6}$/.test(c);
function cleanData(d,old){d=d&&typeof d==='object'?d:{};const o=old||{};const r={
 col:hexOk(d.col)?d.col:(o.col||'#2f7cf6'),
 look:{hat:ACC_HATS.includes(d.look&&d.look.hat)?d.look.hat:'none',band:hexOk(d.look&&d.look.band)?d.look.band:'#ffffff',cape:hexOk(d.look&&d.look.cape)?d.look.cape:'',trail:ACC_TRAILS.includes(d.look&&d.look.trail)?d.look.trail:'none',win:ACC_WINS.includes(d.look&&d.look.win)?d.look.win:'dance',bp:['none','flames','stars','waves','sakura','stripes','kanji'].includes(d.look&&d.look.bp)?d.look.bp:'none',sk:['none','ronin','disciple','samurai','robot','dragon','skeleton'].includes(d.look&&d.look.sk)?d.look.sk:'none'},
 ph:typeof d.ph==='string'?d.ph.replace(/[\u0000-\u001f<>]/g,'').slice(0,24):'',
 fin:typeof d.fin==='string'&&/^[a-z]{2,12}$/.test(d.fin)?d.fin:'random',
 pm:typeof d.pm==='string'&&/^[a-z0-9]{2,16}$/.test(d.pm)?d.pm:'random',
 ru:d.ru==='tags5'?'tags5':'time',du:[60,90,120,180].includes(+d.du)?+d.du:90,
 stats:o.stats||{games:0,wins:0,losses:0,tags:0},
 prog:typeof d.prog==='string'&&d.prog.length<3000?d.prog:(o.prog||'')};return r}
async function hashPw(pw,salt){const k=await crypto.subtle.importKey('raw',new TextEncoder().encode(pw),'PBKDF2',false,['deriveBits']);const b=await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:new TextEncoder().encode(salt),iterations:60000},k,256);return [...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('')}
const J=(o,s=200)=>new Response(JSON.stringify(o),{status:s,headers:{'content-type':'application/json; charset=utf-8','cache-control':'no-store'}});
export class Accounts{
 constructor(state,env){this.state=state;this.env=env||{};this.sql=state.storage.sql;
  this.sql.exec("CREATE TABLE IF NOT EXISTS users(k TEXT PRIMARY KEY,name TEXT,salt TEXT,hash TEXT,data TEXT,created INTEGER)");
  this.sql.exec("CREATE TABLE IF NOT EXISTS sess(t TEXT PRIMARY KEY,k TEXT,created INTEGER)");
  this.sql.exec("CREATE TABLE IF NOT EXISTS fails(k TEXT PRIMARY KEY,n INTEGER,ts INTEGER)");
  try{this.sql.exec("ALTER TABLE users ADD COLUMN adm INTEGER DEFAULT 0")}catch(e){}
  if(!this.sql.exec("SELECT k FROM users WHERE adm=1").toArray().length)for(const n of String(this.env.ADMINS||'').toLowerCase().split(',').map(s=>s.trim()).filter(Boolean))this.sql.exec("UPDATE users SET adm=1 WHERE k=?",n)}
 one(q,...a){const r=this.sql.exec(q,...a).toArray();return r[0]||null}
 user(req){const t=(req.headers.get('Authorization')||'').replace(/^Bearer /,'');if(!t||t.length>80)return null;const s=this.one("SELECT k FROM sess WHERE t=?",t);if(!s)return null;const u=this.one("SELECT * FROM users WHERE k=?",s.k);return u?{...u,t}:null}
 isAdmin(u){if(!u)return false;if(u.adm==1)return true;if(!this.one("SELECT k FROM users WHERE adm=1")&&String(this.env.ADMINS||'').toLowerCase().split(',').map(s=>s.trim()).filter(Boolean).includes(u.k)){this.sql.exec("UPDATE users SET adm=1 WHERE k=?",u.k);u.adm=1;return true}return false}
 out(u){return{name:u.name,data:JSON.parse(u.data),admin:this.isAdmin(u)}}
 session(k){const t=crypto.randomUUID()+crypto.randomUUID().slice(0,8);this.sql.exec("INSERT INTO sess(t,k,created) VALUES(?,?,?)",t,k,Date.now());return t}
 async fetch(req){const u=new URL(req.url),p=u.pathname.replace(/^\/api/,''),m=req.method;
  let b={};if(m==='POST'||m==='PUT'){const tx=await req.text();if(tx.length>6000)return J({err:'Trop long.'},413);try{b=JSON.parse(tx||'{}')}catch(e){return J({err:'Requête invalide.'},400)}}
  if(p==='/register'&&m==='POST'){const name=String(b.name||'').trim().replace(/\s+/g,' ');const pw=String(b.pass||'');
   if(!/^[\p{L}\p{N}_\- ]{3,14}$/u.test(name))return J({err:'Pseudo : 3 à 14 lettres, chiffres, espaces, - ou _.'},400);
   if(pw.length<6||pw.length>64)return J({err:'Mot de passe : au moins 6 caractères.'},400);
   const k=name.toLowerCase();if(this.one("SELECT k FROM users WHERE k=?",k))return J({err:'Ce pseudo est déjà pris.'},409);
   const salt=crypto.randomUUID(),hash=await hashPw(pw,salt),data=cleanData(b.data,null);
   this.sql.exec("INSERT INTO users(k,name,salt,hash,data,created) VALUES(?,?,?,?,?,?)",k,name,salt,hash,JSON.stringify(data),Date.now());
   return J({token:this.session(k),name,data})}
  if(p==='/login'&&m==='POST'){const k=String(b.name||'').trim().replace(/\s+/g,' ').toLowerCase().slice(0,14);const f=this.one("SELECT n,ts FROM fails WHERE k=?",k);
   if(f&&f.n>=8&&Date.now()-f.ts<10*60000)return J({err:'Trop d\'essais. Réessaie dans 10 minutes.'},429);
   const usr=this.one("SELECT * FROM users WHERE k=?",k);
   if(!usr||await hashPw(String(b.pass||''),usr.salt)!==usr.hash){this.sql.exec("INSERT INTO fails(k,n,ts) VALUES(?,1,?) ON CONFLICT(k) DO UPDATE SET n=CASE WHEN ?-ts>600000 THEN 1 ELSE n+1 END,ts=?",k,Date.now(),Date.now(),Date.now());return J({err:'Pseudo ou mot de passe incorrect.'},401)}
   this.sql.exec("DELETE FROM fails WHERE k=?",k);return J({token:this.session(k),...this.out(usr)})}
  if(p==='/top'&&m==='GET'){const rows=this.sql.exec("SELECT name,data FROM users").toArray().map(r=>{const d=JSON.parse(r.data);return{name:r.name,col:d.col,wins:d.stats.wins|0,games:d.stats.games|0,tags:d.stats.tags|0}}).filter(r=>r.games>0).sort((a,b)=>b.wins-a.wins||b.tags-a.tags).slice(0,10);return J({top:rows})}
  const me=this.user(req);if(!me)return J({err:'Connecte-toi d\'abord.'},401);
  if(p==='/me'&&m==='GET')return J(this.out(me));
  if(p==='/me'&&m==='PUT'){const old=JSON.parse(me.data);const data=cleanData(b.data,old);let name=me.name,k=me.k;
   if(b.name&&String(b.name).trim()!==me.name){const nn=String(b.name).trim().replace(/\s+/g,' ');if(!/^[\p{L}\p{N}_\- ]{3,14}$/u.test(nn))return J({err:'Pseudo : 3 à 14 lettres, chiffres, espaces, - ou _.'},400);
    const nk=nn.toLowerCase();if(nk!==k&&this.one("SELECT k FROM users WHERE k=?",nk))return J({err:'Ce pseudo est déjà pris.'},409);
    this.sql.exec("UPDATE users SET k=?,name=? WHERE k=?",nk,nn,k);this.sql.exec("UPDATE sess SET k=? WHERE k=?",nk,k);k=nk;name=nn}
   this.sql.exec("UPDATE users SET data=? WHERE k=?",JSON.stringify(data),k);return J({name,data,admin:this.isAdmin(me)})}
  if(p==='/stats'&&m==='POST'){const d=JSON.parse(me.data);d.stats=d.stats||{games:0,wins:0,losses:0,tags:0};d.stats.games++;if(b.r==='win')d.stats.wins++;else d.stats.losses++;d.stats.tags+=Math.max(0,Math.min(60,b.tags|0));this.sql.exec("UPDATE users SET data=? WHERE k=?",JSON.stringify(d),me.k);return J({data:d})}
  if(p.startsWith('/admin/')){if(!this.isAdmin(me))return J({err:'Réservé à l\'admin.'},403);
   let lob={};try{lob=JSON.parse(req.headers.get('X-Lobby')||'{}')}catch(e){}
   if(p==='/admin/overview'&&m==='GET'){const rows=this.sql.exec("SELECT k,name,data,created,adm FROM users ORDER BY created DESC").toArray();const now=Date.now();let g=0,tg=0;
    const users=rows.map(r=>{const d=JSON.parse(r.data),s=d.stats||{};g+=s.games|0;tg+=s.tags|0;return{k:r.k,name:r.name,col:d.col,created:r.created,games:s.games|0,wins:s.wins|0,losses:s.losses|0,tags:s.tags|0,admin:r.adm==1}});
    const ses=this.sql.exec("SELECT COUNT(*) AS n FROM sess").toArray()[0].n;
    return J({lobby:lob,accounts:rows.length,new24:rows.filter(r=>now-r.created<864e5).length,new7:rows.filter(r=>now-r.created<7*864e5).length,games:g,tags:tg,sessions:ses,users})}
   if(p==='/admin/user'&&m==='POST'){const k=String(b.k||'').toLowerCase();const u=this.one("SELECT * FROM users WHERE k=?",k);if(!u)return J({err:'Compte introuvable.'},404);
    if(b.act==='delete'){if(k===me.k)return J({err:'Tu ne peux pas supprimer ton propre compte ici.'},400);this.sql.exec("DELETE FROM users WHERE k=?",k);this.sql.exec("DELETE FROM sess WHERE k=?",k);return J({ok:true})}
    if(b.act==='reset'||b.act==='setstats'){const d=JSON.parse(u.data);const s=b.act==='reset'?{games:0,wins:0,losses:0,tags:0}:{games:Math.max(0,b.stats.games|0),wins:Math.max(0,b.stats.wins|0),losses:Math.max(0,b.stats.losses|0),tags:Math.max(0,b.stats.tags|0)};d.stats=s;this.sql.exec("UPDATE users SET data=? WHERE k=?",JSON.stringify(d),k);return J({ok:true,stats:s})}
    if(b.act==='logout'){this.sql.exec("DELETE FROM sess WHERE k=?",k);return J({ok:true})}
    return J({err:'Action inconnue.'},400)}
   return J({err:'Inconnu.'},404)}
  if(p==='/logout'&&m==='POST'){this.sql.exec("DELETE FROM sess WHERE t=?",me.t);return J({ok:true})}
  return J({err:'Inconnu.'},404)}
}

export class Lobby {
  constructor(state){this.state=state}
  info(ws){try{return ws.deserializeAttachment()||{}}catch(e){return{}}}
  set(ws,o){ws.serializeAttachment(o)}
  send(ws,o){try{ws.send(JSON.stringify(o))}catch(e){}}
  byId(id){return this.state.getWebSockets(id)[0]}
  count(ex){const all=this.state.getWebSockets().filter(w=>w!==ex&&this.info(w).id);for(const w of all)this.send(w,{t:'count',n:all.length})}
  async fetch(req){
    if(new URL(req.url).pathname==='/stats'){const all=this.state.getWebSockets().map(w=>this.info(w)).filter(i=>i.id);const inM=all.filter(i=>i.partner).length;return new Response(JSON.stringify({online:all.length,waiting:all.length-inM,matches:Math.floor(inM/2),total:(await this.state.storage.get('mt'))||0}),{headers:{'content-type':'application/json'}})}
    if(req.headers.get('Upgrade')!=='websocket')return new Response('websocket attendu',{status:426});
    const [client,server]=Object.values(new WebSocketPair());
    const id=crypto.randomUUID().slice(0,12);
    this.state.acceptWebSocket(server,[id]);this.set(server,{id,partner:null});
    this.pair(server);this.count();
    return new Response(null,{status:101,webSocket:client});
  }
  pair(ws){const me=this.info(ws);const other=this.state.getWebSockets().find(w=>{if(w===ws)return false;const i=this.info(w);return i.id&&!i.partner});
    if(!other){this.send(ws,{t:'wait'});return}const o=this.info(other);
    this.set(other,{id:o.id,partner:me.id});this.set(ws,{id:me.id,partner:o.id});
    this.send(other,{t:'match',role:'host'});this.send(ws,{t:'match',role:'guest'});this.state.storage.get('mt').then(n=>this.state.storage.put('mt',(n||0)+1))}
  webSocketMessage(ws,msg){if(typeof msg!=='string'||msg.length>4096)return;const p=this.info(ws).partner;if(!p)return;const w=this.byId(p);if(w){try{w.send(msg)}catch(e){}}}
  gone(ws){const me=this.info(ws);this.set(ws,{id:null,partner:null});
    if(me.partner){const w=this.byId(me.partner);if(w){const o=this.info(w);this.set(w,{id:o.id,partner:null});this.send(w,{t:'peers',n:1})}}this.count(ws)}
  webSocketClose(ws){this.gone(ws);try{ws.close()}catch(e){}}
  webSocketError(ws){this.gone(ws)}
}

const SRC='https://raw.githubusercontent.com/gryzzz/touche-/main/index.html';
let MEM=null,MEMT=0;
async function page(env){if(env.ASSETS)return env.ASSETS.fetch('http://x/index.html').then(r=>r.text());
  const now=Date.now();if(MEM&&now-MEMT<60000)return MEM;
  try{const r=await fetch(SRC+'?v='+Math.floor(now/60000),{cf:{cacheTtl:30}});if(r.ok){MEM=await r.text();MEMT=now}}catch(e){}return MEM}
export default {
  async fetch(req,env){const u=new URL(req.url);
    if(u.pathname==='/ws/match')return env.LOBBY.get(env.LOBBY.idFromName('lobby')).fetch(req);
    if(u.pathname.startsWith('/api/admin/')){let lob='{}';try{lob=await (await env.LOBBY.get(env.LOBBY.idFromName('lobby')).fetch('http://x/stats')).text()}catch(e){}const h=new Headers(req.headers);h.set('X-Lobby',lob);return env.ACCOUNTS.get(env.ACCOUNTS.idFromName('accounts')).fetch(new Request(req,{headers:h}))}
    if(u.pathname.startsWith('/api/'))return env.ACCOUNTS.get(env.ACCOUNTS.idFromName('accounts')).fetch(req);
    if(u.pathname==='/og.png'){const r=await fetch(SRC.replace('index.html','og.png'),{cf:{cacheTtl:3600}});return new Response(r.body,{status:r.status,headers:{'content-type':'image/png','cache-control':'public, max-age=3600'}})}
    if(u.pathname!=='/'&&u.pathname!=='/index.html')return Response.redirect(u.origin+'/',302);
    const h=await page(env);
    if(!h)return new Response('Le jeu se charge… réessaie dans un instant.',{status:503,headers:{'content-type':'text/plain; charset=utf-8'}});
    return new Response(h,{headers:{'content-type':'text/html; charset=utf-8','cache-control':'no-cache'}})}
};
