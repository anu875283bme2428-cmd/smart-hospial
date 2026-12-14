import 'dotenv/config';
import express, { Request, Response, NextFunction } from 'express';
import helmet from 'helmet';
import cors from 'cors';
import rateLimit from 'express-rate-limit';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { Pool } from 'pg';
import { z } from 'zod';

const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const JWT_SECRET = process.env.JWT_SECRET!;
if (!JWT_SECRET) throw new Error('JWT_SECRET is required');

type Role = 'super_admin'|'hospital_admin'|'doctor'|'receptionist'|'nurse'|'pharmacist'|'lab_staff'|'patient';
type Perm = 'patients:read'|'patients:write'|'patients:delete'|'appointments:read'|'appointments:write'|'audit:read';

// Central RBAC map: one place to review who can do what
const PERMS: Record<Role, Perm[]> = {
  super_admin:    ['patients:read','patients:write','patients:delete','appointments:read','appointments:write','audit:read'],
  hospital_admin: ['patients:read','patients:write','patients:delete','appointments:read','appointments:write','audit:read'],
  doctor:         ['patients:read','patients:write','appointments:read','appointments:write'],
  receptionist:   ['patients:read','patients:write','appointments:read','appointments:write'],
  nurse:          ['patients:read','appointments:read'],
  pharmacist:     ['patients:read'],
  lab_staff:      ['patients:read'],
  patient:        ['appointments:read','appointments:write'],
};

interface AuthReq extends Request { user?: { id: string; role: Role } }

const auth = (req: AuthReq, res: Response, next: NextFunction) => {
  const token = req.headers.authorization?.replace('Bearer ', '');
  try { req.user = jwt.verify(token ?? '', JWT_SECRET) as AuthReq['user']; next(); }
  catch { res.status(401).json({ error: 'Unauthorized' }); }
};
const can = (perm: Perm) => (req: AuthReq, res: Response, next: NextFunction) =>
  PERMS[req.user!.role]?.includes(perm) ? next() : res.status(403).json({ error: 'Forbidden' });

const audit = (req: AuthReq, action: string, entity: string, entityId?: string) =>
  pool.query('INSERT INTO audit_logs(user_id,action,entity,entity_id,ip) VALUES($1,$2,$3,$4,$5)',
    [req.user?.id ?? null, action, entity, entityId ?? null, req.ip]).catch(console.error);

const wrap = (fn: (q: AuthReq, s: Response) => Promise<unknown>) =>
  (q: AuthReq, s: Response, n: NextFunction) => fn(q, s).catch(n);

const app = express();
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors({ origin: process.env.CLIENT_ORIGIN }));
app.use(express.json({ limit: '1mb' }));
app.use('/api/auth', rateLimit({ windowMs: 15 * 60_000, max: 30 }));

app.get('/', (_req, res) => {
  res.type('html').send(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Smart Hospital</title>
  <style>
    :root{--navy:#14213d;--blue:#2874de;--teal:#18a999;--bg:#f4f7fb;--line:#e5eaf2;--muted:#718096}
    *{box-sizing:border-box}body{margin:0;font-family:Segoe UI,Arial,sans-serif;background:var(--bg);color:#1d2940}
    .login-wrap{min-height:100vh;display:grid;place-items:center;padding:24px;background:linear-gradient(135deg,#edf5ff,#f7fafc)}
    .login-card{width:min(430px,100%);background:white;border:1px solid var(--line);border-radius:18px;padding:38px;box-shadow:0 18px 50px rgba(30,55,90,.12)}
    .brand{display:flex;align-items:center;gap:12px;font-weight:800;font-size:20px;color:var(--navy);margin-bottom:28px}
    .brand-mark{width:42px;height:42px;border-radius:12px;display:grid;place-items:center;background:var(--blue);color:white;font-size:25px}
    label{display:block;font-size:13px;font-weight:700;margin:16px 0 7px}.field{width:100%;border:1px solid #d8dfea;border-radius:9px;padding:12px 13px;font:inherit}
    .primary{width:100%;border:0;border-radius:9px;padding:12px;margin-top:20px;background:var(--blue);color:white;font-weight:750;cursor:pointer}
    .hint{font-size:12px;color:var(--muted);margin-top:14px;text-align:center}.error{color:#c53030;font-size:13px;min-height:18px;margin-top:10px}
    .app{display:none;min-height:100vh}.sidebar{position:fixed;inset:0 auto 0 0;width:230px;background:var(--navy);color:white;padding:22px 14px}
    .sidebar .brand{color:white;margin:0 8px 30px}.nav-item{display:block;width:100%;border:0;border-radius:8px;padding:11px 12px;margin:3px 0;background:transparent;color:#bdc9dc;text-align:left;font:inherit;cursor:pointer}
    .nav-item.active,.nav-item:hover{background:#263653;color:white}.main{margin-left:230px;padding:28px 34px}.topbar{display:flex;justify-content:space-between;align-items:center;margin-bottom:24px}
    h1{font-size:26px;margin:0}.user{display:flex;align-items:center;gap:10px;font-size:13px}.avatar{width:36px;height:36px;border-radius:50%;background:#dbeafe;color:#1d4ed8;display:grid;place-items:center;font-weight:800}
    .stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:16px;margin-bottom:22px}.stat{background:white;border:1px solid var(--line);border-radius:13px;padding:18px}
    .stat-name{font-size:12px;color:var(--muted)}.stat-value{font-size:28px;font-weight:800;margin-top:7px}.stat-icon{float:right;color:var(--blue)}
    .panel{background:white;border:1px solid var(--line);border-radius:13px;padding:20px;margin-bottom:18px}.panel-head{display:flex;justify-content:space-between;align-items:center;margin-bottom:14px}.panel h2{font-size:16px;margin:0}
    .button{border:0;border-radius:8px;background:var(--blue);color:white;padding:9px 12px;font-weight:700;cursor:pointer}.search{border:1px solid var(--line);border-radius:8px;padding:8px 10px;width:220px}
    table{width:100%;border-collapse:collapse;font-size:13px}th{text-align:left;color:var(--muted);font-size11px;text-transform:uppercase;padding10px;border-bottom:1px solid var(--line)}td{padding12px 10px;border-bottom:1px solid #f0f3f7}
    .badge{padding:4px 8px;border-radius:20px;background:#dff5ef;color:#08766a;font-size11px;font-weight700}.section{display:none}.section.active{display:block}
    .grid-form{display:grid;grid-template-columns:repeat(2,1fr);gap:12px}.grid-form .field{margin:0}.modal-backdrop{display:none;position:fixed;inset:0;background:rgba(20,33,61,.45);place-items:center;padding20px}.modal-backdrop.open{display:grid}.modal{width:min(520px,100%);background:white;border-radius14px;padding22px}.modal-actions{display:flex;justify-content:flex-end;gap10px;margin-top18px}
    .secondary{border:1px solid var(--line);background:white;color:#344054;border-radius:8px;padding:9px 12px;cursor:pointer}
    @media(max-width:900px){.sidebar{width:72px}.sidebar .brand span,.nav-item span{display:none}.main{margin-left72px}.stats{grid-template-columns:repeat2,1fr}.grid-form{grid-template-columns:1fr}.search{width:150px}}
  </style>
</head>
<body>
  <section id="login" class="login-wrap">
    <form id="loginForm" class="login-card">
      <div class="brand"><div class="brand-mark">+</div><span>Smart Hospital</span></div>
      <h2 style="margin:0 0 4px">Welcome back</h2>
      <p style="color:var(--muted);font-size13px;margin-top6px">Sign in to your hospital workspace</p>
      <label>Email address</label><input id="email" class="field" type="email" value="admin@hospital.com" required>
      <label>Password</label><input id="password" class="field" type="password" value="admin12345" required>
      <div id="loginError" class="error"></div><button class="primary" type="submit">Sign in</button>
      <div class="hint">Demo: admin@hospital.com / admin12345</div>
    </form>
  </section>
  <section id="app" class="app">
    <aside class="sidebar">
      <div class="brand"><div class="brand-mark">+</div><span>Smart Hospital</span></div>
      <button class="nav-item active" data-section="dashboard">▦ <span>Dashboard</span></button>
      <button class="nav-item" data-section="patients">♙ <span>Patients</span></button>
      <button class="nav-item" data-section="appointments">▣ <span>Appointments</span></button>
      <button class="nav-item" id="logout" style="margin-top:24px">↪ <span>Logout</span></button>
    </aside>
    <main class="main">
      <div class="topbar"><h1 id="pageTitle">Dashboard</h1><div class="user"><div class="avatar">A</div><b>Administrator</b></div></div>
      <div id="dashboard" class="section active">
        <div class="stats">
          <div class="stat"><span class="stat-icon">♙</span><div class="stat-name">Total patients</div><div id="patientCount" class="stat-value">0</div></div>
          <div class="stat"><span class="stat-icon">▣</span><div class="stat-name">Appointments</div><div id="appointmentCount" class="stat-value">0</div></div>
          <div class="stat"><span class="stat-icon">＋</span><div class="stat-name">Doctors available</div><div class="stat-value">12</div></div>
          <div class="stat"><span class="stat-icon">◫</span><div class="stat-name">Available beds</div><div class="stat-value">34</div></div>
        </div>
        <div class="panel"><div class="panel-head"><h2>Recent patients</h2></div><table><thead><tr><th>Patient</th><th>ID</th><th>Phone</th><th>Status</th></tr></thead><tbody id="recentPatients"></tbody></table></div>
      </div>
      <div id="patients" class="section">
        <div class="panel"><div class="panel-head"><h2>Patient records</h2><button class="button" id="addPatient">+ Add patient</button></div><input id="patientSearch" class="search" placeholder="Search patients"><table style="margin-top14px"><thead><tr><th>Name</th><th>ID</th><th>Gender</th><th>Phone</th><th>Status</th></tr></thead><tbody id="patientTable"></tbody></table></div>
      </div>
      <div id="appointments" class="section">
        <div class="panel"><div class="panel-head"><h2>Appointments</h2><button class="button" id="addAppointment">+ New appointment</button></div><table><thead><tr><th>Patient</th><th>Doctor</th><th>Date</th><th>Time</th><th>Status</th></tr></thead><tbody id="appointmentTable"></tbody></table></div>
      </div>
    </main>
  </section>
  <div id="patientModal" class="modal-backdrop"><form id="patientForm" class="modal"><h2>Add patient</h2><div class="grid-form"><input id="patientName" class="field" placeholder="Full name" required><select id="patientGender" class="field"><option>male</option><option>female</option><option>other</option></select><input id="patientPhone" class="field" placeholder="Phone" required><input id="patientDob" class="field" type="date" required></div><div class="modal-actions"><button type="button" class="secondary" data-close>Cancel</button><button type="submit" class="button">Save patient</button></div></form></div>
  <div id="appointmentModal" class="modal-backdrop"><form id="appointmentForm" class="modal"><h2>New appointment</h2><div class="grid-form"><input id="appointmentPatient" class="field" placeholder="Patient name" required><input id="appointmentDoctor" class="field" placeholder="Doctor name" required><input id="appointmentDate" class="field" type="date" required><input id="appointmentTime" class="field" type="time" required></div><div class="modal-actions"><button type="button" class="secondary" data-close>Cancel</button><button type="submit" class="button">Schedule</button></div></form></div>
  <script>
    var seedPatients=[{name:'Emma Wilson',id:'PT-2026-1000',gender:'female',phone:'+1 555 0142',dob:'1992-05-18'},{name:'James Chen',id:'PT-2026-1001',gender:'male',phone:'+1 555 0188',dob:'1987-11-02'},{name:'Sofia Martinez',id:'PT-2026-1002',gender:'female',phone:'+1 555 0129',dob:'2000-03-25'}];
    var patients=JSON.parse(localStorage.getItem('sh_patients')||'null')||seedPatients;
    var appointments=JSON.parse(localStorage.getItem('sh_appointments')||'null')||[{patient:'Emma Wilson',doctor:'Dr. Sarah Patel',date:'2026-12-15',time:'09:30',status:'Confirmed'}];
    function save(){localStorage.setItem('sh_patients',JSON.stringify(patients));localStorage.setItem('sh_appointments',JSON.stringify(appointments));render();}
    function esc(v){return String(v).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
    function render(){
      document.getElementById('patientCount').textContent=patients.length;
      document.getElementById('appointmentCount').textContent=appointments.length;
      var rows=patients.map(function(p){return '<tr><td><b>'+esc(p.name)+'</b></td><td>'+esc(p.id)+'</td><td>'+esc(p.phone)+'</td><td><span class="badge">Active</span></td></tr>';}).join('');
      document.getElementById('recentPatients').innerHTML=rows||'<tr><td colspan="4">No patients</td></tr>';
      document.getElementById('patientTable').innerHTML=patients.map(function(p){return '<tr><td><b>'+esc(p.name)+'</b></td><td>'+esc(p.id)+'</td><td>'+esc(p.gender)+'</td><td>'+esc(p.phone)+'</td><td><span class="badge">Active</span></td></tr>';}).join('');
      document.getElementById('appointmentTable').innerHTML=appointments.map(function(a){return '<tr><td>'+esc(a.patient)+'</td><td>'+esc(a.doctor)+'</td><td>'+esc(a.date)+'</td><td>'+esc(a.time)+'</td><td><span class="badge">'+esc(a.status)+'</span></td></tr>';}).join('');
    }
    document.getElementById('loginForm').addEventListener('submit',function(e){e.preventDefault();if(document.getElementById('email').value==='admin@hospital.com'&&document.getElementById('password').value==='admin12345'){sessionStorage.setItem('sh_logged','1');showApp();}else{document.getElementById('loginError').textContent='Invalid email or password.';}});
    function showApp(){document.getElementById('login').style.display='none';document.getElementById('app').style.display='block';render();}
    if(sessionStorage.getItem('sh_logged')==='1')showApp();
    document.querySelectorAll('.nav-item[data-section]').forEach(function(b){b.addEventListener('click',function(){document.querySelectorAll('.nav-item').forEach(function(x){x.classList.remove('active');});b.classList.add('active');document.querySelectorAll('.section').forEach(function(s){s.classList.remove('active');});document.getElementById(b.dataset.section).classList.add('active');document.getElementById('pageTitle').textContent=b.dataset.section.charAt(0).toUpperCase()+b.dataset.section.slice(1);});});
    document.getElementById('logout').addEventListener('click',function(){sessionStorage.removeItem('sh_logged');location.reload();});
    document.getElementById('addPatient').addEventListener('click',function(){document.getElementById('patientModal').classList.add('open');});
    document.getElementById('addAppointment').addEventListener('click',function(){document.getElementById('appointmentModal').classList.add('open');});
    document.querySelectorAll('[data-close]').forEach(function(b){b.addEventListener('click',function(){b.closest('.modal-backdrop').classList.remove('open');});});
    document.getElementById('patientForm').addEventListener('submit',function(e){e.preventDefault();patients.push({name:document.getElementById('patientName').value,gender:document.getElementById('patientGender').value,phone:document.getElementById('patientPhone').value,dob:document.getElementById('patientDob').value,id:'PT-2026-'+(1000+patients.length)});save();this.reset();document.getElementById('patientModal').classList.remove('open');});
    document.getElementById('appointmentForm').addEventListener('submit',function(e){e.preventDefault();appointments.push({patient:document.getElementById('appointmentPatient').value,doctor:document.getElementById('appointmentDoctor').value,date:document.getElementById('appointmentDate').value,time:document.getElementById('appointmentTime').value,status:'Scheduled'});save();this.reset();document.getElementById('appointmentModal').classList.remove('open');});
    document.getElementById('patientSearch').addEventListener('input',function(){var q=this.value.toLowerCase();var filtered=patients.filter(function(p){return p.name.toLowerCase().indexOf(q)>=0||p.id.toLowerCase().indexOf(q)>=0;});document.getElementById('patientTable').innerHTML=filtered.map(function(p){return '<tr><td><b>'+esc(p.name)+'</b></td><td>'+esc(p.id)+'</td><td>'+esc(p.gender)+'</td><td>'+esc(p.phone)+'</td><td><span class="badge">Active</span></td></tr>';}).join('');});
  </script>
</body>
</html>`);
});

app.get('/api/health', wrap(async (_req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ status: 'ok', database: 'connected' });
  } catch {
    res.status(503).json({ status: 'degraded', database: 'disconnected' });
  }
}));

// ---------- Auth (lockout after 5 failures) ----------
app.post('/api/auth/login', wrap(async (req, res) => {
  const { email, password } = z.object({ email: z.string().email(), password: z.string().min(8) }).parse(req.body);
  const { rows: [u] } = await pool.query('SELECT * FROM users WHERE email=$1 AND is_active', [email.toLowerCase()]);
  if (u?.locked_until && new Date(u.locked_until) > new Date()) return res.status(423).json({ error: 'Account locked. Try later.' });
  if (!u || !(await bcrypt.compare(password, u.password_hash))) {
    if (u) await pool.query(`UPDATE users SET failed_logins=failed_logins+1,
      locked_until = CASE WHEN failed_logins+1>=5 THEN now()+interval '15 minutes' END WHERE id=$1`, [u.id]);
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  await pool.query('UPDATE users SET failed_logins=0, locked_until=NULL WHERE id=$1', [u.id]);
  (req as AuthReq).user = { id: u.id, role: u.role };
  audit(req, 'login', 'user', u.id);
  const token = jwt.sign({ id: u.id, role: u.role }, JWT_SECRET, { expiresIn: '8h' });
  res.json({ token, user: { id: u.id, name: u.full_name, role: u.role } });
}));

// ---------- Patients (CRUD, soft delete, audited reads) ----------
const patientSchema = z.object({
  full_name: z.string().min(2), dob: z.string().date(), gender: z.enum(['male','female','other']),
  phone: z.string().regex(/^\+?[0-9 ]{7,15}$/), email: z.string().email().optional(),
  address: z.string().optional(), blood_group: z.string().optional(), emergency_contact: z.string().optional(),
});

app.get('/api/patients', auth, can('patients:read'), wrap(async (req, res) => {
  const q = `%${String(req.query.search ?? '')}%`;
  const { rows } = await pool.query(
    `SELECT id,patient_code,full_name,dob,gender,phone FROM patients
     WHERE deleted_at IS NULL AND (full_name ILIKE $1 OR patient_code ILIKE $1) ORDER BY created_at DESC LIMIT 100`, [q]);
  res.json(rows);
}));
app.get('/api/patients/:id', auth, can('patients:read'), wrap(async (req, res) => {
  const { rows: [p] } = await pool.query('SELECT * FROM patients WHERE id=$1 AND deleted_at IS NULL', [req.params.id]);
  if (!p) return res.status(404).json({ error: 'Not found' });
  audit(req, 'view', 'patient', p.id);
  res.json(p);
}));
app.post('/api/patients', auth, can('patients:write'), wrap(async (req, res) => {
  const d = patientSchema.parse(req.body);
  const { rows: [p] } = await pool.query(
    `INSERT INTO patients(full_name,dob,gender,phone,email,address,blood_group,emergency_contact)
     VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *`,
    [d.full_name, d.dob, d.gender, d.phone, d.email, d.address, d.blood_group, d.emergency_contact]);
  audit(req, 'create', 'patient', p.id);
  res.status(201).json(p);
}));
app.put('/api/patients/:id', auth, can('patients:write'), wrap(async (req, res) => {
  const d = patientSchema.partial().parse(req.body);
  const { rows: [p] } = await pool.query(
    `UPDATE patients SET full_name=COALESCE($2,full_name), phone=COALESCE($3,phone), email=COALESCE($4,email),
     address=COALESCE($5,address) WHERE id=$1 AND deleted_at IS NULL RETURNING *`,
    [req.params.id, d.full_name, d.phone, d.email, d.address]);
  if (!p) return res.status(404).json({ error: 'Not found' });
  audit(req, 'update', 'patient', p.id);
  res.json(p);
}));
app.delete('/api/patients/:id', auth, can('patients:delete'), wrap(async (req, res) => {
  await pool.query('UPDATE patients SET deleted_at=now() WHERE id=$1', [req.params.id]);
  audit(req, 'delete', 'patient', String(req.params.id));
  res.status(204).end();
}));

// ---------- Appointments (double booking rejected by DB constraint) ----------
const apptSchema = z.object({
  patient_id: z.string().uuid(), doctor_id: z.string().uuid(),
  starts_at: z.string().datetime(), ends_at: z.string().datetime(), reason: z.string().optional(),
});
app.post('/api/appointments', auth, can('appointments:write'), wrap(async (req, res) => {
  const d = apptSchema.parse(req.body);
  try {
    const { rows: [a] } = await pool.query(
      `INSERT INTO appointments(patient_id,doctor_id,department_id,starts_at,ends_at,reason)
       VALUES($1,$2,(SELECT department_id FROM doctors WHERE id=$2),$3,$4,$5) RETURNING *`,
      [d.patient_id, d.doctor_id, d.starts_at, d.ends_at, d.reason]);
    audit(req, 'create', 'appointment', a.id);
    res.status(201).json(a);
  } catch (e: any) {
    if (e.code === '23P01') return res.status(409).json({ error: 'Doctor already booked for this time slot' });
    throw e;
  }
}));
app.patch('/api/appointments/:id/status', auth, can('appointments:write'), wrap(async (req, res) => {
  const { status } = z.object({ status: z.enum(['scheduled','confirmed','checked_in','completed','cancelled','no_show']) }).parse(req.body);
  const { rows: [a] } = await pool.query('UPDATE appointments SET status=$2 WHERE id=$1 RETURNING *', [req.params.id, status]);
  if (!a) return res.status(404).json({ error: 'Not found' });
  audit(req, `status:${status}`, 'appointment', a.id);
  res.json(a);
}));

app.get('/api/audit-logs', auth, can('audit:read'), wrap(async (_req, res) => {
  const { rows } = await pool.query('SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 200');
  res.json(rows);
}));

app.use((err: any, _req: Request, res: Response, _next: NextFunction) => {
  if (err instanceof z.ZodError) return res.status(400).json({ error: 'Validation failed', details: err.flatten().fieldErrors });
  console.error(err);
  res.status(500).json({ error: 'Internal server error' });
});

app.listen(Number(process.env.PORT ?? 4000), () => console.log('API running'));
