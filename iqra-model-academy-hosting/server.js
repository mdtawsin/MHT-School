const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto');
const PORT=process.env.PORT||3000, ADMIN_USER=process.env.ADMIN_USERNAME||'admin';
const ADMIN_PASS=process.env.ADMIN_PASSWORD||'';
const SECRET=process.env.SESSION_SECRET||crypto.randomBytes(32).toString('hex');
const DB_FILE=process.env.DATA_FILE||path.join(__dirname,'data.json');
const COLS=['classes','students','subjects','teachers','teacherHistory','notices','gallery','results','achievers','comments','routine','guardianLogins','studentAttendance','teacherAttendance','teacherLeave'];
let db;
try{db=JSON.parse(fs.readFileSync(DB_FILE,'utf8'));}catch{db=JSON.parse(fs.readFileSync(path.join(__dirname,'seed.json'),'utf8'));}
// migrate: ensure collections + merge any missing seed settings keys (keeps live data/passwords)
const seed=JSON.parse(fs.readFileSync(path.join(__dirname,'seed.json'),'utf8'));
for(const c of COLS)if(!Array.isArray(db[c]))db[c]=seed[c]||[];
db.settings={...(seed.settings||{}),...(db.settings||{})};
function save(){fs.writeFileSync(DB_FILE,JSON.stringify(db));}
// English digits in displayed text (names untouched)
const BN='০১২৩৪৫৬৭৮৯';const enDigits=x=>{if(typeof x==='string'){for(let i=0;i<10;i++)x=x.split(BN[i]).join(String(i));return x;}if(Array.isArray(x))return x.map(enDigits);if(x&&typeof x==='object'){for(const k in x)x[k]=enDigits(x[k]);}return x;};
for(const c of ['subjects','notices','gallery','classes'])db[c]=enDigits(db[c]);db.settings=enDigits(db.settings);
save();
const norm=s=>String(s||'').trim().replace(/\s+/g,' ').normalize('NFC').toLowerCase();
const today=()=>new Date().toLocaleDateString('en-CA',{timeZone:'Asia/Dhaka'});
function token(p){const b=Buffer.from(JSON.stringify({...p,e:Date.now()+7*864e5})).toString('base64url');return b+'.'+crypto.createHmac('sha256',SECRET).update(b).digest('hex');}
function auth(req){try{const t=(req.headers.authorization||'').replace('Bearer ','');const[b,s]=t.split('.');if(crypto.createHmac('sha256',SECRET).update(b).digest('hex')!==s)return null;const p=JSON.parse(Buffer.from(b,'base64url'));return p.e>Date.now()?p:null;}catch{return null;}}
function send(res,code,obj){res.writeHead(code,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'});res.end(JSON.stringify(obj));}
function body(req){return new Promise(r=>{let d='';req.on('data',c=>{d+=c;if(d.length>8e6)req.destroy();});req.on('end',()=>{try{r(JSON.parse(d||'{}'))}catch{r({})}});});}
const MIME={'.html':'text/html; charset=utf-8','.js':'text/javascript','.css':'text/css','.png':'image/png','.jpg':'image/jpeg','.jpeg':'image/jpeg','.webp':'image/webp','.json':'application/json','.svg':'image/svg+xml'};
const server=http.createServer(async(req,res)=>{
 const url=new URL(req.url,'http://x');
 if(url.pathname==='/api/login'&&req.method==='POST'){const{username,password}=await body(req);
  if(ADMIN_PASS&&norm(username)===norm(ADMIN_USER)&&password===ADMIN_PASS)return send(res,200,{token:token({role:'admin',name:'অ্যাডমিন'}),role:'admin',displayName:'অ্যাডমিন'});
  const g=db.guardianLogins.find(x=>norm(x.username)===norm(username));
  if(g&&g.password===password){const st=db.students.find(s=>s.id===g.studentId);if(st&&!st.archived)return send(res,200,{token:token({role:'user',studentId:g.studentId,name:st.name}),role:'user',displayName:st.name,studentId:g.studentId});}
  const st=db.students.find(s=>!s.archived&&norm(s.name)===norm(username)&&norm(s.name)===norm(password)&&!db.guardianLogins.some(x=>x.studentId===s.id));
  if(st)return send(res,200,{token:token({role:'user',studentId:st.id,name:st.name}),role:'user',displayName:st.name,studentId:st.id});
  return send(res,401,{error:'লগইন হয়নি। নাম আর পাসওয়ার্ড ঠিক আছে কিনা দেখে আবার চেষ্টা করুন।'});}
 if(url.pathname.startsWith('/api/')){const me=auth(req);if(!me)return send(res,401,{error:'আগে লগইন করুন'});
  if(url.pathname==='/api/site'&&req.method==='GET'){const out=JSON.parse(JSON.stringify(db));if(me.role!=='admin'){out.guardianLogins=[];out.teacherAttendance=out.teacherAttendance.map(a=>({id:a.id,teacherId:a.teacherId,date:a.date,status:a.status,time:a.time}));}out.me=me;out.today=today();return send(res,200,out);}
  const b=await body(req);
  if(url.pathname==='/api/comment'){if(!String(b.text||'').trim())return send(res,400,{error:'মন্তব্য লিখুন'});db.comments.push({id:Date.now(),name:me.name,studentId:me.studentId||null,text:String(b.text).slice(0,1000),date:today(),hidden:false});save();return send(res,200,{ok:true});}
  if(url.pathname==='/api/change-password'&&me.role==='user'){const st=db.students.find(s=>s.id===me.studentId);let g=db.guardianLogins.find(x=>x.studentId===me.studentId);
   const cur=g?g.password:st.name;if(b.current!==cur)return send(res,400,{error:'বর্তমান পাসওয়ার্ড ভুল'});
   if(!b.next||String(b.next).length<6)return send(res,400,{error:'নতুন পাসওয়ার্ড কমপক্ষে 6 অক্ষর দিন'});
   if(g)g.password=b.next;else db.guardianLogins.push({id:Date.now(),studentId:st.id,username:st.name,password:b.next});save();return send(res,200,{ok:true});}
  // teacher self check-in (admin or teacher via admin panel camera) handled as admin action below
  if(me.role!=='admin')return send(res,403,{error:'শুধু অ্যাডমিন বদলাতে পারবে। অভিভাবক শুধু দেখতে ও মন্তব্য করতে পারবেন।'});
  if(url.pathname==='/api/admin/settings'){Object.assign(db.settings,b);save();return send(res,200,{ok:true});}
  if(url.pathname==='/api/admin/guardian'){const st=db.students.find(s=>s.id===b.studentId);if(!st)return send(res,404,{error:'শিক্ষার্থী পাওয়া যায়নি'});
   if(b.reset){db.guardianLogins=db.guardianLogins.filter(x=>x.studentId!==st.id);}
   else{let g=db.guardianLogins.find(x=>x.studentId===st.id);if(g){if(b.username)g.username=b.username;if(b.password)g.password=b.password;}else db.guardianLogins.push({id:Date.now(),studentId:st.id,username:b.username||st.name,password:b.password||st.name});}
   save();return send(res,200,{ok:true});}
  if(url.pathname==='/api/admin/student-attendance'){ // {date,classId,present:[ids]}
   db.studentAttendance=db.studentAttendance.filter(a=>!(a.date===b.date&&a.classId===b.classId));
   for(const s of db.students.filter(s=>s.classId===b.classId&&!s.archived))db.studentAttendance.push({id:Date.now()+s.id,date:b.date,classId:b.classId,studentId:s.id,present:(b.present||[]).includes(s.id)});
   save();return send(res,200,{ok:true});}
  if(url.pathname==='/api/admin/teacher-attendance'){ // {teacherId,status,time,photoUrl,note}
   const ex=db.teacherAttendance.find(a=>a.teacherId===b.teacherId&&a.date===(b.date||today()));
   if(ex)Object.assign(ex,{status:b.status,time:b.time||ex.time||'',photoUrl:b.photoUrl??ex.photoUrl,note:b.note||''});
   else db.teacherAttendance.push({id:Date.now(),teacherId:b.teacherId,date:b.date||today(),status:b.status,time:b.time||'',photoUrl:b.photoUrl||null,note:b.note||''});
   save();return send(res,200,{ok:true});}
  const m=url.pathname.match(/^\/api\/admin\/(\w+)$/);
  if(m&&COLS.includes(m[1])){const col=db[m[1]],name=m[1];
   if(b.action==='add'){b.item.id=b.item.id||Date.now();if(name==='teachers'){b.item.status=b.item.status||'active';db.teacherHistory.push({id:Date.now()+1,teacherId:b.item.id,event:'যোগ হয়েছেন',date:today(),note:''});}col.push(b.item);}
   else if(b.action==='update'){const i=col.findIndex(x=>x.id===b.item.id);if(i<0)return send(res,404,{error:'পাওয়া যায়নি'});
     const old={...col[i]};col[i]={...col[i],...b.item};
     if(name==='teachers'&&b.item.status&&b.item.status!==old.status)db.teacherHistory.push({id:Date.now(),teacherId:b.item.id,event:b.item.status==='active'?'আবার কর্মরত':b.item.status==='retired'?'রিটায়ার্ড':'বাদ',date:today(),note:b.item.statusNote||''});}
   else if(b.action==='archive'){const it=col.find(x=>x.id===b.id);if(it){it.archived=true;if(name==='teachers'){it.status=b.status||'removed';it.statusDate=today();it.statusNote=b.note||'';db.teacherHistory.push({id:Date.now(),teacherId:it.id,event:it.status==='retired'?'রিটায়ার্ড':'বাদ',date:today(),note:b.note||''});}}}
   else if(b.action==='restore'){const it=col.find(x=>x.id===b.id);if(it){it.archived=false;if(name==='teachers'){it.status='active';db.teacherHistory.push({id:Date.now(),teacherId:it.id,event:'আবার কর্মরত',date:today(),note:''});}}}
   else if(b.action==='reorder'){for(const id of b.order||[]){const it=col.find(x=>x.id===id);if(it)it.sortOrder=(b.order.indexOf(id)+1);} }
   else if(b.action==='delete'){ // permanent delete only for routine periods/subjects/classes with no history rule; others archive
     if(['routine','subjects','classes','teacherLeave'].includes(name)){const i=col.findIndex(x=>x.id===b.id);if(i>=0)col.splice(i,1);}
     else{const it=col.find(x=>x.id===b.id);if(it)it.archived=true;}}
   else return send(res,400,{error:'অজানা কাজ'});
   save();return send(res,200,{ok:true});}
  return send(res,404,{error:'not found'});}
 let f=url.pathname==='/'?'index.html':decodeURIComponent(url.pathname.slice(1));
 const fp=path.join(__dirname,'public',f);
 if(!fp.startsWith(path.join(__dirname,'public'))||!fs.existsSync(fp)||fs.statSync(fp).isDirectory()){res.writeHead(404);return res.end('Not found');}
 res.writeHead(200,{'Content-Type':MIME[path.extname(fp).toLowerCase()]||'application/octet-stream','Cache-Control':f==='index.html'?'no-cache':'public,max-age=86400'});fs.createReadStream(fp).pipe(res);
});
server.listen(PORT,()=>console.log('ইকরা মডেল একাডেমি চলছে পোর্টে',PORT,ADMIN_PASS?'':'⚠ ADMIN_PASSWORD সেট করা নেই — অ্যাডমিন লগইন বন্ধ থাকবে'));
