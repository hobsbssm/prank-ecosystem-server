'use strict';
/* THE PRANK ECOSYSTEM server — المُحرّك + يا ساتر!
 * Zero-dependency Node. Consent-first: server validates identity, link,
 * per-type permission, duration and global stop before any prank task.
 * REST + SSE. Persistence: JSON file if DATA_FILE set, else in-memory. */
const http = require('http'), crypto = require('crypto'), fs = require('fs');
const persistence = require('./persistence');
const PORT = process.env.PORT || 3000;
const SECRET = process.env.SERVER_SECRET || crypto.randomBytes(32).toString('hex');
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || '';
const DATA_FILE = process.env.DATA_FILE || '';
const CODE_TTL_MS = +(process.env.CODE_TTL_MS || 30 * 60 * 1000);
const TASK_TTL_MS = +(process.env.TASK_TTL_MS || 5 * 60 * 1000);
const ONLINE_MS = 90 * 1000;
const PRANK_TYPES = ['freeze', 'black', 'alarm', 'sounds', 'control'];
const id = p => p + '_' + crypto.randomBytes(9).toString('base64url');
const now = () => Date.now();
const hmac = s => crypto.createHmac('sha256', SECRET).update(s).digest('base64url');
const codeHash = c => crypto.createHash('sha256').update(SECRET + ':' + c).digest('hex');

let db = { users: {}, devices: {}, pairing: {}, permissions: {}, connections: {}, tasks: {}, history: [] };
if (DATA_FILE && fs.existsSync(DATA_FILE)) { try { db = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')); } catch (e) { console.error('data load', e.message); } }
let saveTimer = null;
let backup = null;
function save() { if (backup) backup.schedule(2000); if (!DATA_FILE) return; clearTimeout(saveTimer); saveTimer = setTimeout(() => { try { fs.writeFileSync(DATA_FILE + '.tmp', JSON.stringify(db)); fs.renameSync(DATA_FILE + '.tmp', DATA_FILE); } catch (e) { console.error('save', e.message); } }, 200); }

// SSE subscribers: key "user:<id>" | "device:<id>" -> Set<res>
const subs = new Map();
function emit(key, event, data) { const s = subs.get(key); if (!s) return; const line = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`; for (const r of s) { try { r.write(line); } catch (_) {} } }

// auth tokens: base64url(payload).hmac
function makeToken(sub, kind) { const p = Buffer.from(JSON.stringify({ sub, kind, exp: now() + 30 * 864e5 })).toString('base64url'); return p + '.' + hmac(p); }
function readToken(t) { if (!t || !t.includes('.')) return null; const [p, sig] = t.split('.'); if (hmac(p) !== sig) return null; try { const o = JSON.parse(Buffer.from(p, 'base64url')); return o.exp > now() ? o : null; } catch (_) { return null; } }
// Async scrypt at moderate cost: scryptSync at default cost blocked the
// event loop for tens of seconds on Render free tier (2026-12-26 incident:
// app showed «لا اتصال بالخادم»). Params are stored so cost can rise later.
const SCRYPT_N = 1024; // N=8192 took 22s+ on Render free CPU (2026-12-26 live test); 1024 ~8x faster
const scryptAsync = (pw, salt, n) => new Promise((res, rej) => crypto.scrypt(pw, salt, 64, { N: n, r: 8, p: 1 }, (e, k) => e ? rej(e) : res(k)));
async function hashPw(pw) { const salt = crypto.randomBytes(16).toString('hex'); return 's2:' + SCRYPT_N + ':' + salt + ':' + (await scryptAsync(pw, salt, SCRYPT_N)).toString('hex'); }
async function checkPw(pw, stored) {
  try {
    const parts = String(stored).split(':');
    const [n, salt, h] = parts[0] === 's2' ? [+parts[1], parts[2], parts[3]] : [16384, parts[0], parts[1]];
    const k = await scryptAsync(pw, salt, n);
    return crypto.timingSafeEqual(Buffer.from(h, 'hex'), k);
  } catch (_) { return false; }
}

// pairing attempt rate limit: key -> [timestamps]
const pairFails = new Map();
function rateLimited(key) { const arr = (pairFails.get(key) || []).filter(t => now() - t < 60e3); pairFails.set(key, arr); return arr.length >= 8; }
function noteFail(key) { const arr = pairFails.get(key) || []; arr.push(now()); pairFails.set(key, arr); }

function devicePerms(deviceId) { const out = {}; for (const t of PRANK_TYPES) out[t] = !!(db.permissions[deviceId + ':' + t] || {}).enabled; return out; }
function publicDevice(d) { return { deviceId: d.deviceId, deviceName: d.deviceName, deviceModel: d.deviceModel, online: now() - d.lastSeen < ONLINE_MS, lastSeen: d.lastSeen, pranksEnabled: d.pranksEnabled, permissions: devicePerms(d.deviceId) }; }
function publicConn(c) { const d = db.devices[c.targetDeviceId]; return { connectionId: c.connectionId, status: c.status, pairedAt: c.pairedAt, requestedAt: c.requestedAt, customName: c.customName || '', controllerName: (db.users[c.controllerId] || {}).username || '', device: d ? publicDevice(d) : null }; }

function expireStale() {
  for (const k in db.pairing) { const p = db.pairing[k]; if (p.status === 'active' && p.expiresAt < now()) p.status = 'expired'; }
  for (const k in db.tasks) { const t = db.tasks[k]; if (['scheduled', 'sent'].includes(t.status) && t.expiresAt < now()) { t.status = 'expired'; db.history.push({ taskId: t.taskId, executionStatus: 'expired', startedAt: null, endedAt: now(), stoppedBy: 'system' }); } }
}
setInterval(() => { expireStale(); save(); }, 30e3).unref();

function dispatchTask(t) {
  const d = db.devices[t.targetDeviceId];
  t.status = 'sent'; t.sentAt = now();
  emit('device:' + t.targetDeviceId, 'prank_task', { taskId: t.taskId, prankType: t.prankType, durationSec: t.durationSec, message: t.message, volume: t.volume, controllerName: (db.users[t.controllerId] || {}).username || '' });
  return d && now() - d.lastSeen < ONLINE_MS;
}
function scheduleCheck() {
  expireStale();
  for (const k in db.tasks) { const t = db.tasks[k]; if (t.status === 'scheduled' && t.scheduledAt <= now()) { const d = db.devices[t.targetDeviceId]; if (d && d.pranksEnabled && devicePerms(t.targetDeviceId)[t.prankType]) dispatchTask(t); else t.status = 'cancelled'; } }
}
setInterval(scheduleCheck, 5e3).unref();

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://x'); const path = url.pathname;
  const send = (code, obj) => { const b = JSON.stringify(obj); res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Access-Control-Allow-Origin': '*' }); res.end(b); };
  if (req.method === 'OPTIONS') { res.writeHead(204, { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'authorization,content-type,x-admin-token,x-device-secret', 'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE' }); return res.end(); }
  if (path === '/admin') { res.writeHead(200,{'Content-Type':'text/html; charset=utf-8'}); return res.end(`<!doctype html><html lang=ar dir=rtl><meta charset=utf-8><title>إدارة المُحرّك</title><body style="font-family:sans-serif;background:#f7f8fa;color:#222;padding:24px"><h1>لوحة إدارة منظومة المقالب</h1><p>أدخل رمز الإدارة لعرض الإحصائيات والسجلات. الإدارة لا تتجاوز موافقات المستخدمين أبداً.</p><input id=t type=password placeholder="رمز الإدارة" style="padding:10px"><button onclick="load()" style="padding:10px 18px">عرض</button><pre id=o style="background:#fff;padding:16px;border-radius:16px;white-space:pre-wrap"></pre><script>async function load(){let r=await fetch('/api/admin/stats',{headers:{'x-admin-token':document.getElementById('t').value}});document.getElementById('o').textContent=JSON.stringify(await r.json(),null,2)}</script></body></html>`); }
  if (path === '/health') return send(200, { ok: true, service: 'prank-ecosystem', version: '1.2.8', persistence: persistence.getStatus(), uptimeSec: Math.round(process.uptime()), users: Object.keys(db.users).length, devices: Object.keys(db.devices).length });
  let body = '';
  req.on('data', c => { body += c; if (body.length > 1e6) req.destroy(); });
  req.on('end', () => {
    let b = {}; try { b = body ? JSON.parse(body) : {}; } catch (_) { return send(400, { error: 'bad_json' }); }
    const auth = readToken((req.headers.authorization || '').replace('Bearer ', '') || url.searchParams.get('token') || '');
    const user = auth && auth.kind === 'user' ? db.users[auth.sub] : null;
    const seg = path.split('/').filter(Boolean); // api,...
    const deviceAuth = dId => { const d = db.devices[dId]; return d && req.headers['x-device-secret'] && crypto.timingSafeEqual(Buffer.from(codeHash(req.headers['x-device-secret'])), Buffer.from(d.secretHash)) ? d : null; };
    route().catch(e => { console.error(e); if (!res.headersSent) send(500, { error: 'server_error' }); });
    async function route() {
      // ---- auth
      if (path === '/api/auth/register' && req.method === 'POST') {
        const { username, email, password } = b;
        if (!username || !email || !password || password.length < 6) return send(400, { error: 'invalid_input' });
        if (Object.values(db.users).some(u => u.email === email.toLowerCase())) return send(409, { error: 'email_taken' });
        const u = { userId: id('usr'), username: String(username).slice(0, 40), email: email.toLowerCase(), passwordHash: await hashPw(password), createdAt: now() };
        db.users[u.userId] = u; save();
        return send(201, { token: makeToken(u.userId, 'user'), user: { userId: u.userId, username: u.username, email: u.email } });
      }
      if (path === '/api/auth/login' && req.method === 'POST') {
        const u = Object.values(db.users).find(x => x.email === String(b.email || '').toLowerCase());
        if (!u || !(await checkPw(String(b.password || ''), u.passwordHash))) return send(401, { error: 'bad_credentials' });
        return send(200, { token: makeToken(u.userId, 'user'), user: { userId: u.userId, username: u.username, email: u.email } });
      }
      if (path === '/api/auth/forgot' && req.method === 'POST') return send(200, { ok: true, note: 'reset email arrives in stage 5' });
      // ---- target device
      if (path === '/api/devices/register' && req.method === 'POST') {
        const secret = crypto.randomBytes(24).toString('base64url');
        const d = { deviceId: id('dev'), deviceName: String(b.deviceName || 'جهازي').slice(0, 40), deviceModel: String(b.deviceModel || '').slice(0, 60), secretHash: codeHash(secret), lastSeen: now(), pranksEnabled: true, createdAt: now() };
        db.devices[d.deviceId] = d;
        for (const t of PRANK_TYPES) db.permissions[d.deviceId + ':' + t] = { deviceId: d.deviceId, prankType: t, enabled: false, grantedAt: null, revokedAt: null };
        save(); return send(201, { deviceId: d.deviceId, deviceSecret: secret });
      }
      if (seg[1] === 'devices' && seg[2]) {
        const d = deviceAuth(seg[2]); if (!d) return send(401, { error: 'bad_device_secret' });
        d.lastSeen = now();
        if (seg[3] === 'heartbeat') { save(); return send(200, { ok: true }); }
        if (seg[3] === 'permissions' && req.method === 'PUT') {
          for (const t of PRANK_TYPES) if (t in b) { const p = db.permissions[d.deviceId + ':' + t]; p.enabled = !!b[t]; if (p.enabled) p.grantedAt = now(); else p.revokedAt = now(); }
          save(); return send(200, { permissions: devicePerms(d.deviceId) });
        }
        if (seg[3] === 'enabled' && req.method === 'PUT') { d.pranksEnabled = !!b.enabled; save(); return send(200, { pranksEnabled: d.pranksEnabled }); }
        if (seg[3] === 'pairing-code' && req.method === 'POST') {
          for (const k in db.pairing) if (db.pairing[k].deviceId === d.deviceId && db.pairing[k].status === 'active') db.pairing[k].status = 'superseded';
          let code; do { code = String(crypto.randomInt(0, 1000000)).padStart(6, '0'); } while (db.pairing[codeHash(code)] && db.pairing[codeHash(code)].status === 'active');
          db.pairing[codeHash(code)] = { deviceId: d.deviceId, expiresAt: now() + CODE_TTL_MS, status: 'active' };
          save(); return send(201, { code, expiresAt: now() + CODE_TTL_MS });
        }
        if (seg[3] === 'connections' && req.method === 'GET') return send(200, { connections: Object.values(db.connections).filter(c => c.targetDeviceId === d.deviceId && c.status !== 'removed').map(publicConn) });
        if (seg[3] === 'connections' && seg[4]) {
          const c = db.connections[seg[4]]; if (!c || c.targetDeviceId !== d.deviceId) return send(404, { error: 'not_found' });
          if (seg[5] === 'approve') { c.status = 'approved'; c.pairedAt = now(); }
          else if (seg[5] === 'reject') c.status = 'rejected';
          else if (seg[5] === 'remove') c.status = 'removed';
          else if (seg[5] === 'rename') c.customName = String(b.name || '').slice(0, 40);
          else return send(404, { error: 'not_found' });
          save(); emit('user:' + c.controllerId, 'connection_update', publicConn(c));
          return send(200, { connection: publicConn(c) });
        }
        if (seg[3] === 'stop-current' && req.method === 'POST') {
          let stopped = 0;
          for (const k in db.tasks) { const t = db.tasks[k]; if (t.targetDeviceId === d.deviceId && ['sent', 'running', 'scheduled'].includes(t.status)) { t.status = 'stopped'; stopped++; db.history.push({ taskId: t.taskId, executionStatus: 'stopped', startedAt: t.sentAt || null, endedAt: now(), stoppedBy: 'target' }); emit('user:' + t.controllerId, 'prank_stopped', { taskId: t.taskId, stoppedBy: 'target' }); } }
          save(); return send(200, { stopped });
        }
        if (seg[3] === 'tasks' && seg[4] && seg[5] === 'ack') { // target reports started/finished
          const t = db.tasks[seg[4]]; if (!t || t.targetDeviceId !== d.deviceId) return send(404, { error: 'not_found' });
          if (b.state === 'running') { t.status = 'running'; db.history.push({ taskId: t.taskId, executionStatus: 'running', startedAt: now(), endedAt: null, stoppedBy: null }); }
          if (b.state === 'done') { t.status = 'done'; db.history.push({ taskId: t.taskId, executionStatus: 'done', startedAt: t.sentAt || null, endedAt: now(), stoppedBy: null }); }
          save(); return send(200, { ok: true });
        }
        if (seg[3] === 'tasks' && req.method==='GET') return send(200,{tasks:Object.values(db.tasks).filter(t=>t.targetDeviceId===d.deviceId&&t.status==='sent').map(t=>({taskId:t.taskId,prankType:t.prankType,durationSec:t.durationSec,message:t.message,volume:t.volume,controllerName:(db.users[t.controllerId]||{}).username||''}))});
        if (seg[3] === 'history') return send(200, { history: db.history.filter(h => { const t = db.tasks[h.taskId]; return t && t.targetDeviceId === d.deviceId; }).slice(-100) });
        return send(404, { error: 'not_found' });
      }
      // ---- controller (user auth required below)
      if (path === '/api/events' && req.method === 'GET') {
        const key = auth ? (auth.kind === 'user' ? 'user:' + auth.sub : null) : (url.searchParams.get('deviceId') && deviceAuth(url.searchParams.get('deviceId')) ? 'device:' + url.searchParams.get('deviceId') : null);
        if (!key) return send(401, { error: 'unauthorized' });
        res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive', 'Access-Control-Allow-Origin': '*' });
        res.write('event: hello\ndata: {}\n\n');
        if (!subs.has(key)) subs.set(key, new Set()); subs.get(key).add(res);
        const hb = setInterval(() => { try { res.write(': hb\n\n'); } catch (_) {} }, 25e3);
        req.on('close', () => { clearInterval(hb); subs.get(key).delete(res); });
        return;
      }
      if (path === '/api/admin/stats') {
        if (!ADMIN_TOKEN || req.headers['x-admin-token'] !== ADMIN_TOKEN) return send(401, { error: 'unauthorized' });
        return send(200, { users: Object.keys(db.users).length, devices: Object.keys(db.devices).length, connections: Object.values(db.connections).filter(c => c.status === 'approved').length, tasks: Object.keys(db.tasks).length, history: db.history.slice(-50) });
      }
      if (!user) return send(401, { error: 'unauthorized' });
      if (path === '/api/pair' && req.method === 'POST') {
        const key = user.userId + ':' + req.socket.remoteAddress;
        if (rateLimited(key)) return send(429, { error: 'too_many_attempts' });
        expireStale();
        const p = db.pairing[codeHash(String(b.code || ''))];
        if (!p || p.status !== 'active') { noteFail(key); return send(404, { error: p && p.status === 'used' ? 'code_used' : p && p.status === 'superseded' ? 'code_superseded' : p ? 'code_expired' : 'code_invalid' }); }
        p.status = 'used'; // single use, even before approval
        let c = Object.values(db.connections).find(x => x.controllerId === user.userId && x.targetDeviceId === p.deviceId && x.status !== 'removed');
        if (!c) { c = { connectionId: id('con'), controllerId: user.userId, targetDeviceId: p.deviceId, status: 'pending', requestedAt: now(), pairedAt: null, customName: '' }; db.connections[c.connectionId] = c; }
        else if (c.status === 'rejected') { c.status = 'pending'; c.requestedAt = now(); }
        save(); emit('device:' + p.deviceId, 'pairing_request', publicConn(c));
        return send(201, { connection: publicConn(c) });
      }
      if (path === '/api/my/devices' && req.method === 'GET')
        return send(200, { devices: Object.values(db.connections).filter(c => c.controllerId === user.userId && c.status !== 'removed').map(publicConn) });
      if (seg[1] === 'my' && seg[2] === 'devices' && seg[3]) {
        const c = db.connections[seg[3]]; if (!c || c.controllerId !== user.userId) return send(404, { error: 'not_found' });
        if (req.method === 'DELETE') { c.status = 'removed'; save(); emit('device:' + c.targetDeviceId, 'connection_update', publicConn(c)); return send(200, { ok: true }); }
        if (req.method === 'PUT') { c.customName = String(b.name || '').slice(0, 40); save(); return send(200, { connection: publicConn(c) }); }
      }
      if (path === '/api/my/history') return send(200, { history: db.history.filter(h => { const t = db.tasks[h.taskId]; return t && t.controllerId === user.userId; }).slice(-100) });
      if (path === '/api/pranks' && req.method === 'POST') {
        const c = db.connections[b.connectionId];
        if (!c || c.controllerId !== user.userId) return send(404, { error: 'connection_not_found' });
        if (c.status !== 'approved') return send(403, { error: 'not_approved' });
        if (!PRANK_TYPES.includes(b.prankType)) return send(400, { error: 'bad_prank_type' });
        const d = db.devices[c.targetDeviceId];
        if (!d.pranksEnabled) return send(403, { error: 'pranks_disabled_by_target' });
        if (!devicePerms(d.deviceId)[b.prankType]) return send(403, { error: 'prank_not_permitted' });
        const durationSec = Math.min(300, Math.max(5, +b.durationSec || 30));
        const scheduledAt = b.scheduledAt ? +b.scheduledAt : now();
        const t = { taskId: id('tsk'), controllerId: user.userId, targetDeviceId: d.deviceId, connectionId: c.connectionId, prankType: b.prankType, durationSec, message: String(b.message || '').slice(0, 200), volume: Math.min(70, Math.max(0, +b.volume || 50)), scheduledAt, expiresAt: Math.max(scheduledAt, now()) + TASK_TTL_MS, status: 'scheduled', repeatLeft: Math.min(10, Math.max(1, +b.repeat || 1)) - 1, createdAt: now() };
        db.tasks[t.taskId] = t;
        let online = null;
        if (scheduledAt <= now() + 1000) online = dispatchTask(t);
        save();
        return send(201, { task: { taskId: t.taskId, status: t.status, prankType: t.prankType, durationSec, scheduledAt, expiresAt: t.expiresAt }, targetOnline: online });
      }
      if (seg[1] === 'pranks' && seg[2] && seg[3] === 'stop') {
        const t = db.tasks[seg[2]]; if (!t || t.controllerId !== user.userId) return send(404, { error: 'not_found' });
        t.status = 'stopped'; db.history.push({ taskId: t.taskId, executionStatus: 'stopped', startedAt: t.sentAt || null, endedAt: now(), stoppedBy: 'controller' });
        emit('device:' + t.targetDeviceId, 'prank_stop', { taskId: t.taskId }); save();
        return send(200, { ok: true });
      }
      return send(404, { error: 'not_found' });
    }
  });
});
if (require.main === module) (async () => {
  const restored = await persistence.restore();
  if (restored && restored.users) { db = Object.assign({ users:{},devices:{},pairing:{},permissions:{},connections:{},tasks:{},history:[] }, restored); }
  backup = persistence.start(() => db, () => Object.keys(db.users).length === 0 && Object.keys(db.devices).length === 0);
  server.listen(PORT, () => console.log('prank-ecosystem listening', PORT));
})();
module.exports = server;
