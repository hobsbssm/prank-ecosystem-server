'use strict';
process.env.PORT = '0'; process.env.ADMIN_TOKEN = 'test-admin';
const server = require('./server');
let base, pass = 0, fail = 0;
const ok = (name, cond) => { cond ? pass++ : fail++; console.log((cond ? 'PASS' : 'FAIL'), name); };
async function call(method, path, body, headers = {}) {
  const r = await fetch(base + path, { method, headers: { 'Content-Type': 'application/json', ...headers }, body: body ? JSON.stringify(body) : undefined });
  return { status: r.status, json: await r.json().catch(() => ({})) };
}
(async () => {
  await new Promise(r => server.listen(0, r));
  base = 'http://127.0.0.1:' + server.address().port;
  ok('health', (await call('GET', '/health')).json.ok);
  // controller account
  const reg = await call('POST', '/api/auth/register', { username: 'حسين', email: 'a@b.c', password: 'secret1' });
  ok('register', reg.status === 201 && reg.json.token);
  const auth = { Authorization: 'Bearer ' + reg.json.token };
  ok('login wrong pw rejected', (await call('POST', '/api/auth/login', { email: 'a@b.c', password: 'nope' })).status === 401);
  // target device + consent (only black + sounds allowed)
  const dev = await call('POST', '/api/devices/register', { deviceName: 'جوال صاحبي', deviceModel: 'Redmi Note 10 Pro' });
  ok('device register', dev.status === 201 && dev.json.deviceSecret);
  const dh = { 'x-device-secret': dev.json.deviceSecret };
  const did = dev.json.deviceId;
  const perms = await call('PUT', `/api/devices/${did}/permissions`, { black: true, sounds: true }, dh);
  ok('consent set', perms.json.permissions.black && !perms.json.permissions.freeze);
  // pairing code
  const pc = await call('POST', `/api/devices/${did}/pairing-code`, {}, dh);
  ok('6-digit code', /^\d{6}$/.test(pc.json.code));
  ok('wrong code rejected', (await call('POST', '/api/pair', { code: '000000' === pc.json.code ? '111111' : '000000' }, auth)).status === 404);
  const pair = await call('POST', '/api/pair', { code: pc.json.code }, auth);
  ok('pair request pending', pair.status === 201 && pair.json.connection.status === 'pending');
  const cid = pair.json.connection.connectionId;
  ok('code single-use', (await call('POST', '/api/pair', { code: pc.json.code }, auth)).json.error === 'code_used');
  // prank before approval blocked
  ok('prank before approval blocked', (await call('POST', '/api/pranks', { connectionId: cid, prankType: 'black' }, auth)).status === 403);
  // target approves
  const appr = await call('POST', `/api/devices/${did}/connections/${cid}/approve`, {}, dh);
  ok('approve link', appr.json.connection.status === 'approved');
  // allowed prank dispatched, disallowed blocked
  const p1 = await call('POST', '/api/pranks', { connectionId: cid, prankType: 'black', durationSec: 9999, message: 'يا ساتر!' }, auth);
  ok('allowed prank sent, duration clamped', p1.status === 201 && p1.json.task.durationSec === 300 && p1.json.task.status === 'sent');
  ok('disallowed prank blocked', (await call('POST', '/api/pranks', { connectionId: cid, prankType: 'freeze' }, auth)).json.error === 'prank_not_permitted');
  // target emergency stop
  const stop = await call('POST', `/api/devices/${did}/stop-current`, {}, dh);
  ok('emergency stop', stop.json.stopped >= 1);
  // revoke consent + disable all
  await call('PUT', `/api/devices/${did}/permissions`, { black: false }, dh);
  ok('revoked consent blocks', (await call('POST', '/api/pranks', { connectionId: cid, prankType: 'black' }, auth)).status === 403);
  await call('PUT', `/api/devices/${did}/permissions`, { black: true }, dh);
  await call('PUT', `/api/devices/${did}/enabled`, { enabled: false }, dh);
  ok('disable-all blocks', (await call('POST', '/api/pranks', { connectionId: cid, prankType: 'black' }, auth)).json.error === 'pranks_disabled_by_target');
  await call('PUT', `/api/devices/${did}/enabled`, { enabled: true }, dh);
  // scheduled future task stays scheduled
  const sched = await call('POST', '/api/pranks', { connectionId: cid, prankType: 'sounds', scheduledAt: Date.now() + 3600e3 }, auth);
  ok('scheduled task pending', sched.json.task.status === 'scheduled');
  // my devices + history + admin
  ok('my devices', (await call('GET', '/api/my/devices', null, auth)).json.devices.length === 1);
  ok('history recorded', (await call('GET', '/api/my/history', null, auth)).json.history.length >= 1);
  ok('admin stats guarded', (await call('GET', '/api/admin/stats')).status === 401);
  ok('admin stats', (await call('GET', '/api/admin/stats', null, { 'x-admin-token': 'test-admin' })).json.devices === 1);
  // unlink
  ok('unlink', (await call('DELETE', `/api/my/devices/${cid}`, null, auth)).json.ok);
  ok('prank after unlink blocked', (await call('POST', '/api/pranks', { connectionId: cid, prankType: 'black' }, auth)).status === 403);
  console.log(`\n${pass} passed, ${fail} failed`);
  server.close(); process.exit(fail ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
