const express=require('express');
const helmet=require('helmet');
const cookieSession=require('cookie-session');
const rateLimit=require('express-rate-limit');
const crypto=require('crypto');
const fs=require('fs');
const path=require('path');
const app=express();
const PORT=process.env.PORT||3000;
const DATA=process.env.DATA_FILE||path.join(__dirname,'data','fixora.json');
fs.mkdirSync(path.dirname(DATA),{recursive:true});
const empty={users:[],jobs:[],applications:[]};
let db;
try{db=JSON.parse(fs.readFileSync(DATA,'utf8'))}catch{db=empty;fs.writeFileSync(DATA,JSON.stringify(db,null,2))}
function save(){const tmp=DATA+'.tmp';fs.writeFileSync(tmp,JSON.stringify(db,null,2));fs.renameSync(tmp,DATA)}
const hash=p=>crypto.scryptSync(p,'FIXORA-v1',64).toString('hex');
const safe=u=>({id:u.id,name:u.name,role:u.role,wilaya:u.wilaya,commune:u.commune,phone:u.phone,trade:u.trade||'',bio:u.bio||'',companyType:u.companyType||''});
function seedAdmin(){
 const email=(process.env.ADMIN_EMAIL||'').toLowerCase();
 const pass=process.env.ADMIN_PASSWORD||'';
 if(email&&pass&&!db.users.some(u=>u.email===email)){db.users.push({id:crypto.randomUUID(),name:'مدير المنصة',email,password:hash(pass),role:'admin',wilaya:'الجزائر',createdAt:new Date().toISOString()});save()}
}
seedAdmin();
app.disable('x-powered-by');
app.use(helmet({contentSecurityPolicy:false}));
app.use(express.json({limit:'1mb'}));
app.use(cookieSession({name:'fixora_session',keys:(process.env.SESSION_KEYS||'change-this-development-key').split(','),httpOnly:true,sameSite:'lax',secure:process.env.NODE_ENV==='production',maxAge:7*24*60*60*1000}));
app.use('/api',rateLimit({windowMs:15*60*1000,limit:180,standardHeaders:true,legacyHeaders:false}));
const auth=(req,res,next)=>{const u=db.users.find(x=>x.id===req.session?.uid);if(!u)return res.status(401).json({error:'سجّل الدخول أولاً'});req.user=u;next()};
const admin=(req,res,next)=>{if(req.user.role!=='admin')return res.status(403).json({error:'غير مسموح'});next()};
const text=(v,n=500)=>String(v||'').trim().slice(0,n);
app.get('/api/public',(req,res)=>res.json({
 stats:{workers:db.users.filter(u=>u.role==='worker').length,employers:db.users.filter(u=>u.role==='employer').length,jobs:db.jobs.filter(j=>j.status==='open').length},
 jobs:db.jobs.filter(j=>j.status==='open').sort((a,b)=>b.createdAt.localeCompare(a.createdAt)).slice(0,12).map(j=>({...j,owner:undefined})),
 workers:db.users.filter(u=>u.role==='worker').slice(-9).reverse().map(safe)
}));
app.get('/api/me',auth,(req,res)=>res.json({user:safe(req.user)}));
app.post('/api/register',(req,res)=>{
 const {name,email,password,role,wilaya,commune,phone,trade,companyType}=req.body||{};
 if(!text(name,100)||!text(email,160)||!String(password||'').match(/^.{8,}$/)||!['worker','employer'].includes(role)||!text(wilaya,80)||!text(phone,30))return res.status(400).json({error:'تحقق من البيانات. كلمة المرور يجب أن تكون 8 أحرف على الأقل.'});
 const mail=text(email,160).toLowerCase();if(db.users.some(u=>u.email===mail))return res.status(409).json({error:'هذا البريد مسجل مسبقاً'});
 const u={id:crypto.randomUUID(),name:text(name,100),email:mail,password:hash(password),role,wilaya:text(wilaya,80),commune:text(commune,80),phone:text(phone,30),trade:text(trade,80),companyType:text(companyType,50),bio:'',createdAt:new Date().toISOString()};
 db.users.push(u);save();req.session.uid=u.id;res.json({user:safe(u)});
});
app.post('/api/login',(req,res)=>{const mail=text(req.body?.email,160).toLowerCase(),p=String(req.body?.password||'');const u=db.users.find(x=>x.email===mail);if(!u||!crypto.timingSafeEqual(Buffer.from(hash(p)),Buffer.from(u.password)))return res.status(401).json({error:'البريد الإلكتروني أو كلمة المرور غير صحيحة'});req.session.uid=u.id;res.json({user:safe(u)})});
app.post('/api/logout',(req,res)=>{req.session=null;res.json({ok:true})});
app.post('/api/jobs',auth,(req,res)=>{
 if(req.user.role!=='employer')return res.status(403).json({error:'نشر العروض مخصص لصاحب العمل'});
 const b=req.body||{};if(!text(b.title,120)||!text(b.category,80)||!text(b.wilaya,80)||!text(b.commune,80)||!text(b.description,2500))return res.status(400).json({error:'أكمل الحقول المطلوبة'});
 const j={id:crypto.randomUUID(),owner:req.user.id,employerName:req.user.name,title:text(b.title,120),category:text(b.category,80),type:text(b.type,40)||'مهمة مؤقتة',wilaya:text(b.wilaya,80),commune:text(b.commune,80),salary:text(b.salary,80)||'حسب الاتفاق',duration:text(b.duration,80)||'حسب الاتفاق',description:text(b.description,2500),status:'open',createdAt:new Date().toISOString()};
 db.jobs.push(j);save();res.status(201).json({job:j});
});
app.get('/api/jobs',(req,res)=>{let a=db.jobs.filter(j=>j.status==='open');const q=text(req.query.q,100).toLowerCase(),w=text(req.query.wilaya,80),c=text(req.query.category,80);if(q)a=a.filter(j=>(j.title+' '+j.description).toLowerCase().includes(q));if(w)a=a.filter(j=>j.wilaya===w);if(c)a=a.filter(j=>j.category===c);res.json({jobs:a.sort((x,y)=>y.createdAt.localeCompare(x.createdAt))})});
app.post('/api/jobs/:id/apply',auth,(req,res)=>{if(req.user.role!=='worker')return res.status(403).json({error:'الترشح مخصص لحساب العامل'});const j=db.jobs.find(x=>x.id===req.params.id&&x.status==='open');if(!j)return res.status(404).json({error:'الإعلان غير متاح'});if(j.owner===req.user.id)return res.status(400).json({error:'لا يمكنك الترشح لإعلانك'});if(db.applications.some(a=>a.jobId===j.id&&a.workerId===req.user.id))return res.status(409).json({error:'سبق أن ترشحت لهذا العرض'});const a={id:crypto.randomUUID(),jobId:j.id,workerId:req.user.id,status:'pending',createdAt:new Date().toISOString()};db.applications.push(a);save();res.status(201).json({ok:true})});
app.get('/api/dashboard',auth,(req,res)=>{const u=req.user;if(u.role==='admin')return res.json({user:safe(u),users:db.users.map(safe),jobs:db.jobs,applications:db.applications.map(a=>({...a,worker:safe(db.users.find(x=>x.id===a.workerId)||{}),job:db.jobs.find(j=>j.id===a.jobId)}))});if(u.role==='employer'){const jobs=db.jobs.filter(j=>j.owner===u.id);const ids=jobs.map(j=>j.id);const applications=db.applications.filter(a=>ids.includes(a.jobId)).map(a=>({...a,worker:safe(db.users.find(x=>x.id===a.workerId)||{}),job:db.jobs.find(j=>j.id===a.jobId)}));return res.json({user:safe(u),jobs,applications})}const applications=db.applications.filter(a=>a.workerId===u.id).map(a=>({...a,job:db.jobs.find(j=>j.id===a.jobId)}));res.json({user:safe(u),applications})});
app.patch('/api/profile',auth,(req,res)=>{const b=req.body||{};req.user.name=text(b.name,100)||req.user.name;req.user.phone=text(b.phone,30)||req.user.phone;req.user.wilaya=text(b.wilaya,80)||req.user.wilaya;req.user.commune=text(b.commune,80);req.user.bio=text(b.bio,1000);if(req.user.role==='worker')req.user.trade=text(b.trade,80);save();res.json({user:safe(req.user)})});
app.patch('/api/applications/:id',auth,(req,res)=>{const a=db.applications.find(x=>x.id===req.params.id);if(!a)return res.status(404).json({error:'الطلب غير موجود'});const j=db.jobs.find(x=>x.id===a.jobId);if(req.user.role!=='admin'&&j?.owner!==req.user.id)return res.status(403).json({error:'غير مسموح'});if(!['accepted','rejected','pending'].includes(req.body.status))return res.status(400).json({error:'حالة غير صالحة'});a.status=req.body.status;save();res.json({ok:true})});
app.delete('/api/jobs/:id',auth,(req,res)=>{const j=db.jobs.find(x=>x.id===req.params.id);if(!j)return res.status(404).json({error:'الإعلان غير موجود'});if(req.user.role!=='admin'&&j.owner!==req.user.id)return res.status(403).json({error:'غير مسموح'});j.status='closed';save();res.json({ok:true})});
app.use(express.static(path.join(__dirname,'public')));
app.get('*',(req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
app.listen(PORT,()=>console.log('FIXORA listening on '+PORT));
