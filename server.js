'use strict';
/* BASRA CITY 3D — خادم أونلاين (بدون أي مكتبات خارجية). تشغيل: node server.js */
const http=require('http'),crypto=require('crypto'),fs=require('fs'),path=require('path'),zlib=require('zlib'),util=require('util');
const scrypt=util.promisify(crypto.scrypt);
const PORT=+process.env.PORT||3000,MAX=100,DATA_DIR=process.env.DATA_DIR||path.join(__dirname,'data'),DATA_FILE=path.join(DATA_DIR,'data.json');
const AUTH_LIMIT=+process.env.AUTH_LIMIT||40;
const OWNER_NAME=String(process.env.OWNER_NAME||'Mustafa').slice(0,20);
const RESERVED=new Set(['admin','administrator','الحاكم','حاكم','governor','owner',OWNER_NAME.toLowerCase()]);
const COLLS=['houses','emp','pay','bans','govinfo'],JOBS=new Set(['police','doctor','taxi','mech','seller','builder','guard']);
fs.mkdirSync(DATA_DIR,{recursive:true});
let DB={users:{},sessions:{},docs:{}};
try{DB=Object.assign(DB,JSON.parse(fs.readFileSync(DATA_FILE,'utf8')))}catch(e){}
DB.users=DB.users||{};DB.sessions=DB.sessions||{};DB.docs=DB.docs||{};for(const c of COLLS)DB.docs[c]=DB.docs[c]||{};
let dirty=false,OWNER_ID=null;const mark=()=>{dirty=true};
function saveNow(){if(!dirty)return;dirty=false;try{const t=DATA_FILE+'.tmp';fs.writeFileSync(t,JSON.stringify(DB));fs.renameSync(t,DATA_FILE)}catch(e){console.error('save error',e.message)}}
setInterval(saveNow,2000);for(const sg of['SIGINT','SIGTERM'])process.on(sg,()=>{saveNow();process.exit(0)});
/* ---------- accounts ---------- */
const sha=s=>crypto.createHash('sha256').update(s).digest('hex');
const byKey=k=>Object.values(DB.users).find(u=>u.key===k);
async function setPass(u,p){u.salt=crypto.randomBytes(16).toString('hex');u.hash=(await scrypt(p,u.salt,64)).toString('hex')}
async function checkPass(u,p){const h=(await scrypt(p,u.salt,64));const a=Buffer.from(u.hash,'hex');return a.length===h.length&&crypto.timingSafeEqual(a,h)}
async function ensureOwner(){const key=OWNER_NAME.toLowerCase();let u=byKey(key);const pass=process.env.OWNER_PASS;
 if(!u){const id=crypto.randomBytes(8).toString('hex'),p=pass||crypto.randomBytes(6).toString('hex');u={id,name:OWNER_NAME,key,owner:true,created:Date.now()};await setPass(u,p);DB.users[id]=u;mark();if(!pass)console.log('\n*** تم إنشاء حساب الحاكم ***\nالاسم:',OWNER_NAME,'\nكلمة السر:',p,'\n(الأفضل ضبط OWNER_PASS في إعدادات الاستضافة)\n')}
 else if(pass){await setPass(u,pass);mark()}
 u.owner=true;OWNER_ID=u.id;DB.docs.govinfo.main={id:u.id};mark()}
function newToken(id){const t=crypto.randomBytes(24).toString('hex');DB.sessions[sha(t)]={id,exp:Date.now()+30*864e5};mark();return t}
function authToken(t){if(typeof t!=='string'||t.length<20||t.length>80)return null;const s=DB.sessions[sha(t)];if(!s||s.exp<Date.now())return null;return DB.users[s.id]||null}
setInterval(()=>{const n=Date.now();let c=0;for(const k in DB.sessions)if(DB.sessions[k].exp<n){delete DB.sessions[k];c++}if(c)mark()},3600e3);
const pub=u=>({id:u.id,name:u.name,owner:!!u.owner});
/* ---------- http ---------- */
const rl=new Map();function limited(ip,max){const n=Date.now();let r=rl.get(ip);if(!r||r.t<n){r={t:n+600e3,c:0};rl.set(ip,r)}r.c++;return r.c>max}
setInterval(()=>{const n=Date.now();for(const[k,v]of rl)if(v.t<n)rl.delete(k)},60e3);
const ipOf=req=>String(req.headers['x-forwarded-for']||req.socket.remoteAddress||'').split(',')[0].trim();
const json=(res,code,o)=>{const b=JSON.stringify(o);res.writeHead(code,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});res.end(b)};
function body(req){return new Promise((ok,no)=>{let b='';req.on('data',c=>{b+=c;if(b.length>2048){no(new Error('big'));req.destroy()}});req.on('end',()=>{try{ok(JSON.parse(b||'{}'))}catch(e){no(e)}});req.on('error',no)})}
let INDEX=null,INDEXGZ=null;function loadIndex(){try{INDEX=fs.readFileSync(path.join(__dirname,'index.html'));INDEXGZ=zlib.gzipSync(INDEX,{level:6})}catch(e){INDEX=null}}
loadIndex();
const server=http.createServer(async(req,res)=>{try{const url=req.url.split('?')[0];
 if(req.method==='GET'&&(url==='/'||url==='/index.html')){if(!INDEX)loadIndex();if(!INDEX){res.writeHead(500);return res.end('index.html غير موجود بجانب server.js')}
  const gz=/\bgzip\b/.test(req.headers['accept-encoding']||''),h={'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-cache','X-Content-Type-Options':'nosniff'};if(gz)h['Content-Encoding']='gzip';res.writeHead(200,h);return res.end(gz?INDEXGZ:INDEX)}
 if(url==='/api/health')return json(res,200,{ok:true,game:'basra',online:conns.size,max:MAX});
 if(req.method==='POST'&&(url==='/api/register'||url==='/api/login')){if(limited(ipOf(req),AUTH_LIMIT))return json(res,429,{err:'محاولات كثيرة، انتظر قليلاً'});
  const b=await body(req),name=String(b.u||'').trim(),pw=String(b.p||'');if(pw.length<6||pw.length>64)return json(res,400,{err:'كلمة السر من 6 إلى 64 حرفاً'});
  if(!/^[\p{L}\p{N}_]{3,20}$/u.test(name))return json(res,400,{err:'الاسم 3-20 حرفاً (حروف وأرقام و _ فقط)'});const key=name.toLowerCase();
  if(url==='/api/register'){if(RESERVED.has(key)||byKey(key))return json(res,409,{err:'الاسم محجوز أو مستخدم'});if(Object.keys(DB.users).length>=5000)return json(res,503,{err:'التسجيل مغلق'});
   const u={id:crypto.randomBytes(8).toString('hex'),name,key,owner:false,created:Date.now()};await setPass(u,pw);DB.users[u.id]=u;mark();return json(res,200,{token:newToken(u.id),me:pub(u)})}
  const u=byKey(key);if(!u||!(await checkPass(u,pw)))return json(res,401,{err:'اسم المستخدم أو كلمة السر خاطئة'});return json(res,200,{token:newToken(u.id),me:pub(u)})}
 if(url==='/api/me'){const u=authToken(String(req.headers.authorization||'').replace(/^Bearer /,''));return u?json(res,200,pub(u)):json(res,401,{err:'غير مسجل'})}
 res.writeHead(404);res.end('404')}catch(e){try{json(res,400,{err:'طلب غير صالح'})}catch(_){}}});
/* ---------- websocket (RFC6455 minimal) ---------- */
const conns=new Set();let rosterT=null;
class Conn{constructor(sock){this.sock=sock;this.buf=Buffer.alloc(0);this.frag=null;this.user=null;this.pres={};this.subs=new Map();this.banned=false;this.alive=Date.now();this.msgs=0;this.mt=Date.now();this.lastChat=0;this.t=Date.now();this.closed=false;
  sock.setNoDelay(true);sock.on('data',d=>this.data(d));sock.on('close',()=>this.close());sock.on('error',()=>this.close())}
 data(d){this.alive=Date.now();this.buf=Buffer.concat([this.buf,d]);if(this.buf.length>16384){return this.kill()}
  for(;;){const b=this.buf;if(b.length<2)return;const op=b[0]&15,fin=!!(b[0]&128),mask=!!(b[1]&128);let len=b[1]&127,off=2;if(len===126){if(b.length<4)return;len=b.readUInt16BE(2);off=4}else if(len===127){if(b.length<10)return;if(b.readUInt32BE(2)!==0)return this.kill();len=b.readUInt32BE(6);off=10}
   if(!mask)return this.kill();if(len>8192)return this.kill();if(b.length<off+4+len)return;const mk=b.slice(off,off+4),p=Buffer.from(b.slice(off+4,off+4+len));for(let i=0;i<len;i++)p[i]^=mk[i&3];this.buf=b.slice(off+4+len);
   if(op===8){return this.kill()}if(op===9){this.raw(10,p);continue}if(op===10)continue;
   if(op===1||op===0){if(op===1)this.frag=[];if(!this.frag)return this.kill();this.frag.push(p);if(this.frag.reduce((a,x)=>a+x.length,0)>8192)return this.kill();if(fin){const s=Buffer.concat(this.frag).toString('utf8');this.frag=null;this.msg(s)}}}}
 raw(op,p){if(this.closed)return;const l=p.length,h=l<126?Buffer.from([128|op,l]):Buffer.from([128|op,126,l>>8,l&255]);try{this.sock.write(Buffer.concat([h,p]))}catch(e){}}
 send(o,soft){if(this.closed)return;if(this.sock.writableLength>(soft?262144:4194304)){if(!soft)this.kill();return}this.raw(1,Buffer.from(JSON.stringify(o)))}
 kill(){try{this.sock.destroy()}catch(e){}this.close()}
 close(){if(this.closed)return;this.closed=true;if(conns.delete(this))rosterSoon();for(const x of conns)if(x!==this&&x.user&&this.user&&x.user.id===this.user.id&&false){}}
 msg(s){const n=Date.now();if(n-this.mt>1000){this.mt=n;this.msgs=0}if(++this.msgs>80)return;let m;try{m=JSON.parse(s)}catch(e){return}if(!m||typeof m!=='object')return;
  if(!this.user){if(m.t==='hello')return hello(this,m);return}handleMsg(this,m)}}
const server_upgrade=(req,sock)=>{if(req.url.split('?')[0]!=='/ws'){sock.destroy();return}const key=req.headers['sec-websocket-key'];if(!key||req.headers.upgrade?.toLowerCase()!=='websocket'){sock.destroy();return}
 sock.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '+crypto.createHash('sha1').update(key+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64')+'\r\n\r\n');
 const c=new Conn(sock);setTimeout(()=>{if(!c.user)c.kill()},10000)};
server.on('upgrade',server_upgrade);
setInterval(()=>{const n=Date.now();for(const c of conns){if(n-c.alive>60000)c.kill();else c.raw(9,Buffer.alloc(0))}},20000);
/* ---------- game logic ---------- */
const num=(v,a,b,d=0)=>{v=+v;return Number.isFinite(v)?Math.max(a,Math.min(b,v)):d};
const str=(v,n)=>String(v==null?'':v).replace(/[\u0000-\u001f<>]/g,'').slice(0,n);
function hello(c,m){const u=authToken(m.token);if(!u)return c.send({t:'denied',err:'auth'}),c.kill();
 for(const x of conns)if(x.user&&x.user.id===u.id){x.send({t:'kicked',why:'دخلت من جهاز آخر'});x.kill()}
 if(conns.size>=MAX){c.send({t:'full'});return c.kill()}
 c.user=u;c.id=u.id;c.t=Date.now();c.banned=!!(DB.docs.bans[u.id]&&DB.docs.bans[u.id].on);conns.add(c);
 c.send({t:'ready',me:pub(u)});rosterSoon()}
function rosterSoon(){if(rosterT)return;rosterT=setTimeout(()=>{rosterT=null;const r=[];for(const c of conns)if(!c.banned)r.push({id:c.id,n:c.user.name,t:c.t,j:c.pres.j||'',g:c.user.owner&&c.pres.g?1:0,c:c.pres.c||0});for(const c of conns)c.send({t:'roster',r:c.banned?[]:r})},150)}
function handleMsg(c,m){switch(m.t){
 case'pres':{const d=m.d;if(!d||typeof d!=='object'||c.banned)return;const p=c.pres;let meta=false;
  if('x'in d){if(d.x===null){p.x=null}else{p.x=num(d.x,-500,500);}}if('z'in d){p.z=d.z===null?null:num(d.z,-500,500)}
  if('a'in d)p.a=num(d.a,-10,10);if('v'in d)p.v=Math.round(num(d.v,0,4));if('in'in d)p.in=d.in?1:0;
  if('j'in d){const j=str(d.j,24);if(j!==p.j){p.j=j;meta=true}}if('g'in d){const g=d.g&&c.user.owner?1:0;if(g!==p.g){p.g=g;meta=true}}if('c'in d){const col=Math.round(num(d.c,0,16777215));if(col!==p.c){p.c=col;meta=true}}
  if(meta)rosterSoon();return}
 case'emit':{if(c.banned)return;const topic=m.topic,n=Date.now();
  if(topic==='chat'){if(n-c.lastChat<600)return;c.lastChat=n;const t=str(m.data&&m.data.t,160).trim();if(!t)return;const o={t:'ev',topic:'chat',data:{n:c.user.name,t},by:c.id};for(const x of conns)if(!x.banned)x.send(o)}
  else if(topic==='gov'&&c.user.owner){const d=m.data||{};if(d.t==='ann'){const o={t:'ev',topic:'gov',data:{t:'ann',x:str(d.x,120)},by:c.id};for(const x of conns)if(!x.banned)x.send(o)}}
  return}
 case'sub':{const sid=num(m.sid,1,1e9,0),coll=String(m.coll||''),kind=m.kind==='doc'?'doc':'col';if(!sid||!COLLS.includes(coll)||c.subs.size>40)return;const id=kind==='doc'?str(m.id,40):null;c.subs.set(sid,{kind,coll,id});pushSub(c,sid);return}
 case'unsub':c.subs.delete(m.sid);return;
 case'op':{const rid=m.rid;const r=dbOp(c,m);c.send({t:'ack',rid,ok:!r,err:r||undefined});return}}}
function dbOp(c,m){const coll=String(m.coll||''),id=str(m.id,40),op=m.op;if(!COLLS.includes(coll)||!id||c.banned&&!c.user.owner)return'denied';
 if(coll==='govinfo')return'readonly';if(!(c.user.owner||(coll==='houses'&&id===c.id)))return'denied';const col=DB.docs[coll],cur=col[id];
 if(op==='delete'){if(cur===undefined)return null;delete col[id];afterWrite(coll,id);return null}
 if(op!=='set'&&op!=='update')return'bad op';const d=m.data;if(!d||typeof d!=='object'||Array.isArray(d))return'bad data';let nd;
 if(coll==='houses'){const base=op==='update'?(cur||null):{};if(!base)return'no house';const door=op==='update'&&!('door'in d)?base.door:d.door;if(!Number.isInteger(door)||door<0||door>399)return'bad door';
  for(const k in col)if(k!==id&&col[k].door===door)return'taken';const u=DB.users[id];if(!u)return'no user';
  nd={door,name:str('name'in d?d.name:base.name||'بيت '+u.name,24).trim()||('بيت '+u.name),own:u.name,lock:'lock'in d?!!d.lock:!!base.lock,t:base.t||Date.now()}}
 else if(coll==='emp'){if(!JOBS.has(d.job))return'bad job';nd={job:d.job,title:str(d.title,24),salary:Math.round(num(d.salary,0,2000)),t:Date.now()}}
 else if(coll==='pay'){nd={seq:Math.round(num(d.seq,0,9e15)),amount:Math.round(num(d.amount,-5000,5000)),t:Date.now()}}
 else if(coll==='bans'){nd={on:!!d.on,n:str(d.n,22),t:Date.now()}}
 else return'denied';col[id]=nd;afterWrite(coll,id);return null}
function afterWrite(coll,id){mark();if(coll==='bans'){const on=!!(DB.docs.bans[id]&&DB.docs.bans[id].on);for(const x of conns)if(x.id===id){x.banned=on;if(on)x.send({t:'ev',topic:'sys',data:{banned:1}})}rosterSoon()}
 for(const x of conns)for(const[sid,s]of x.subs)if(s.coll===coll&&(s.kind==='col'||s.id===id))pushSub(x,sid)}
function pushSub(c,sid){const s=c.subs.get(sid);if(!s)return;const col=DB.docs[s.coll];if(s.kind==='doc'){const d=col[s.id];c.send({t:'snap',sid,exists:d!==undefined,d:d===undefined?null:d})}else c.send({t:'col',sid,docs:Object.keys(col).map(k=>({id:k,d:col[k]}))})}
setInterval(()=>{const L=[...conns].filter(c=>!c.banned&&c.pres.x!=null);for(const a of conns){if(a.banned)continue;const ax=a.pres.x,az=a.pres.z;if(ax==null){continue}const out=[];for(const b of L){if(b===a)continue;const dx=b.pres.x-ax,dz=b.pres.z-az,d=dx*dx+dz*dz;if(d<48400)out.push([d,b])}out.sort((p,q)=>p[0]-q[0]);const p=out.slice(0,60).map(([_,b])=>[b.id,b.pres.x,b.pres.z,b.pres.a||0,b.pres.v||0,b.pres.in||0]);
 const sig=JSON.stringify(p);if(sig!==a.lastNear){a.lastNear=sig;a.send({t:'near',p},true)}}},100);
ensureOwner().then(()=>{loadIndex();server.listen(PORT,()=>console.log('BASRA CITY server on :'+PORT+' | max players '+MAX))});
