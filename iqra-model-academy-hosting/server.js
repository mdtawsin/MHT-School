const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto');
const PORT=process.env.PORT||3000, ADMIN_USER=process.env.ADMIN_USERNAME||'admin';
const ADMIN_PASS=process.env.ADMIN_PASSWORD||'';
const SECRET=process.env.SESSION_SECRET||crypto.randomBytes(32).toString('hex');
const DB_FILE=process.env.DATA_FILE||path.join(__dirname,'data.json');
let db;
if(fs.existsSync(DB_FILE)){db=JSON.parse(fs.readFileSync(DB_FILE,'utf8'));}
else{db=JSON.parse(fs.readFileSync(path.join(__dirname,'seed.json'),'utf8'));save();}
function save(){fs.writeFileSync(DB_FILE,JSON.stringify(db));}
const norm=s=>String(s||'').trim().replace(/\s+/g,' ').toLowerCase();
function token(p){const b=Buffer.from(JSON.stringify({...p,e:Date.now()+7*864e5})).toString('base64url');return b+'.'+crypto.createHmac('sha256',SECRET).update(b).digest('hex');}
function auth(req){try{const t=(req.headers.authorization||'').replace('Bearer ','');const[b,s]=t.split('.');if(crypto.createHmac('sha256',SECRET).update(b).digest('hex')!==s)return null;const p=JSON.parse(Buffer.from(b,'base64url'));return p.e>Date.now()?p:null;}catch{return null;}}
function send(res,code,obj){res.writeHead(code,{'Content-Type':'application/json; charset=utf-8'});res.end(JSON.stringify(obj));}
function body(req){return new Promise(r=>{let d='';req.on('data',c=>d+=c);req.on('end',()=>{try{r(JSON.parse(d||'{}'))}catch{r({})}});});}
const MIME={'.html':'text/html; charset=utf-8','.js':'text/javascript','.css':'text/css','.png':'image/png','.jpg':'image/jpeg','.json':'application/json'};
const server=http.createServer(async(req,res)=>{
 const url=new URL(req.url,'http://x');
 if(url.pathname==='/api/login'&&req.method==='POST'){const{username,password}=await body(req);
  if(ADMIN_PASS&&norm(username)===norm(ADMIN_USER)&&password===ADMIN_PASS)return send(res,200,{token:token({role:'admin',name:'অ্যাডমিন'}),role:'admin',displayName:'অ্যাডমিন'});
  const g=db.guardianLogins.find(x=>norm(x.username)===norm(username));
  if(g&&g.password===password){const st=db.students.find(s=>s.id===g.studentId);return send(res,200,{token:token({role:'user',studentId:g.studentId,name:st?.name}),role:'user',displayName:st?.name,studentId:g.studentId});}
  const st=db.students.find(s=>!s.archived&&norm(s.name)===norm(username)&&norm(s.name)===norm(password)&&!db.guardianLogins.some(x=>x.studentId===s.id));
  if(st)return send(res,200,{token:token({role:'user',studentId:st.id,name:st.name}),role:'user',displayName:st.name,studentId:st.id});
  return send(res,401,{error:'লগইন হয়নি। নাম আর পাসওয়ার্ড ঠিক আছে কিনা দেখে আবার চেষ্টা করুন।'});}
 if(url.pathname.startsWith('/api/')){const me=auth(req);if(!me)return send(res,401,{error:'আগে লগইন করুন'});
  if(url.pathname==='/api/site'){const out=JSON.parse(JSON.stringify(db));if(me.role!=='admin')out.guardianLogins=[];out.me=me;return send(res,200,out);}
  const b=await body(req);
  if(url.pathname==='/api/comment'){db.comments.push({id:Date.now(),name:me.name,text:String(b.text||'').slice(0,1000),date:new Date().toISOString().slice(0,10),hidden:false});save();return send(res,200,{ok:true});}
  if(url.pathname==='/api/change-password'&&me.role==='user'){const st=db.students.find(s=>s.id===me.studentId);let g=db.guardianLogins.find(x=>x.studentId===me.studentId);
   const cur=g?g.password:st.name;if(b.current!==cur)return send(res,400,{error:'বর্তমান পাসওয়ার্ড ভুল'});
   if(!b.next||b.next.length<6)return send(res,400,{error:'নতুন পাসওয়ার্ড কমপক্ষে 6 অক্ষর দিন'});
   if(g)g.password=b.next;else db.guardianLogins.push({studentId:st.id,username:st.name,password:b.next});save();return send(res,200,{ok:true});}
  if(me.role!=='admin')return send(res,403,{error:'শুধু অ্যাডমিন বদলাতে পারবে'});
  if(url.pathname==='/api/admin/settings'){Object.assign(db.settings,b);save();return send(res,200,{ok:true});}
  if(url.pathname==='/api/admin/guardian'){const st=db.students.find(s=>s.id===b.studentId);if(!st)return send(res,404,{error:'শিক্ষার্থী পাওয়া যায়নি'});
   if(b.reset){db.guardianLogins=db.guardianLogins.filter(x=>x.studentId!==st.id);}
   else{let g=db.guardianLogins.find(x=>x.studentId===st.id);if(g){if(b.username)g.username=b.username;if(b.password)g.password=b.password;}else db.guardianLogins.push({studentId:st.id,username:b.username||st.name,password:b.password||st.name});}
   save();return send(res,200,{ok:true});}
  const m=url.pathname.match(/^\/api\/admin\/(\w+)$/);
  if(m&&Array.isArray(db[m[1]])){const col=db[m[1]];
   if(b.action==='add'){b.item.id=b.item.id||Date.now();col.push(b.item);}
   else if(b.action==='update'){const i=col.findIndex(x=>x.id===b.item.id);if(i>=0)col[i]={...col[i],...b.item};}
   else if(b.action==='archive'){const it=col.find(x=>x.id===b.id);if(it){it.archived=true;if(m[1]==='teachers'){it.status='removed';it.statusDate=new Date().toISOString().slice(0,10);}}}
   else if(b.action==='delete'){const i=col.findIndex(x=>x.id===b.id);if(i>=0)col.splice(i,1);}
   save();return send(res,200,{ok:true});}
  return send(res,404,{error:'not found'});}
 let f=url.pathname==='/'?'index.html':url.pathname.slice(1);
 const fp=path.join(__dirname,'public',f);
 if(!fp.startsWith(path.join(__dirname,'public'))||!fs.existsSync(fp)||fs.statSync(fp).isDirectory()){res.writeHead(404);return res.end('Not found');}
 res.writeHead(200,{'Content-Type':MIME[path.extname(fp)]||'application/octet-stream'});fs.createReadStream(fp).pipe(res);
});
server.listen(PORT,()=>console.log('ইকরা মডেল একাডেমি চলছে পোর্টে',PORT,ADMIN_PASS?'':'⚠ ADMIN_PASSWORD সেট করা নেই — অ্যাডমিন লগইন বন্ধ থাকবে'));
