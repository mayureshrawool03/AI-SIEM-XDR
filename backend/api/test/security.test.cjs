'use strict';
// Security regressions in the API. Run: cd backend/api && npm test   (no database or web server: the modules are driven directly)
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const path = require('path');
const SRC = path.join(__dirname, '..', 'src');
process.env.JWT_SECRET = crypto.randomBytes(32).toString('hex');
process.env.ADMIN_PASSWORD = 'T1!' + crypto.randomBytes(12).toString('hex');

const ch = require(path.join(SRC, 'ch'));
ch.insert = async () => {};
ch.query = async () => { await new Promise((r) => setTimeout(r, 15)); return []; };       // a slow account lookup: the window the burst attack uses
const auth = require(path.join(SRC, 'auth'));
const users = require(path.join(SRC, 'users'));
auth.initUsers();

function routes(mod, wrap) {
  const t = {}; const api = { get: (p, ...f) => { t['GET ' + p] = f; }, post: (p, ...f) => { t['POST ' + p] = f; } };
  require(path.join(SRC, 'routes', mod))(api, wrap);
  return t;
}
const fakeRes = () => ({ code: 200, body: null, headers: {}, status(c) { this.code = c; return this; }, json(b) { this.body = b; return this; }, setHeader(k, v) { this.headers[k] = v; } });

test('a burst of simultaneous wrong passwords cannot pass the login limit', async () => {
  const login = routes('session')['POST /auth/login'][0];
  const res = await Promise.all(Array.from({ length: 40 }, async (_, i) => { const r = fakeRes(); await login({ body: { username: 'someone.else', password: 'wrong-' + i }, ip: '198.51.100.7', headers: {} }, r); return r.code; }));
  assert.strictEqual(res.filter((c) => c === 401).length, 5);
  assert.strictEqual(res.filter((c) => c === 429).length, 35);
});

test('a finished attempt releases its slot: correct sign-ins are not throttled', async () => {
  const login = routes('session')['POST /auth/login'][0];
  for (let i = 0; i < 12; i++) { const r = fakeRes(); await login({ body: { username: 'admin', password: process.env.ADMIN_PASSWORD }, ip: '198.51.100.8', headers: {} }, r); assert.strictEqual(r.code, 200); }
});

test('before the account list is loaded, a token for a console-made account is refused; a built-in login still works', () => {
  assert.strictEqual(users.isLoaded(), false);
  const run = (name, role) => { const req = { headers: { cookie: 'sid=' + auth.issue(name, role) } }; auth.middleware(req, {}, () => {}); return req.user; };
  assert.strictEqual(run('former.admin', 'admin'), null);
  assert.strictEqual(run('admin', 'super_admin').role, 'super_admin');
});

test('a response action must be a real catalogue entry, not an inherited object key', async () => {
  const t = routes('response', (perm, fn) => [fn]);
  for (const action of ['constructor', 'toString', '__proto__', 'hasOwnProperty', ['block_ip'], 7]) {
    const out = await t['POST /response/actions'][0]({ body: { action, target: 'x', reason: 'a long enough reason', confirm: 'x' }, user: { name: 'a', role: 'analyst' } });
    assert.deepStrictEqual(out, { __status: 400, error: 'unknown action' }, String(action));
  }
});

test('inherited keys are not accepted as time ranges or severity bands', () => {
  const { where, timeRange } = require(path.join(SRC, 'filters'));
  const t = timeRange({ query: { range: 'constructor' } });
  assert.ok(t.from < t.to);
  const w = where({ query: { severity: 'constructor,__proto__' } }, { sev: 'level' });
  assert.ok(!/undefined|level/.test(w.sql), w.sql);
});
