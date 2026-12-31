'use strict';
// Enrollment token routes (src/routes/admin.js): admin only, limits refused (never silently changed), audited, and a clear message for an older ingest image.
const test = require('node:test');
const assert = require('node:assert');
const audit = require('../src/audit');

test('enrollment tokens: permissions, limits, audit entries, older ingest', async () => {
  const entries = []; const realLog = audit.log; audit.log = (...a) => entries.push(a.slice(1)); const realFetch = global.fetch; const sent = []; let answer = () => ({ status: 200, body: {} });
  global.fetch = async (url, o) => { sent.push({ url: String(url), method: o.method, body: o.body ? JSON.parse(o.body) : null }); const a = answer(); return { status: a.status, json: async () => a.body }; };
  const routes = {}; const app = { get: (p, ...f) => { routes['GET ' + p] = f; }, post: (p, ...f) => { routes['POST ' + p] = f; }, put: () => {}, delete: () => {}, patch: () => {} };
  try {
    require('../src/routes/admin')(app, (perm, fn) => [perm, fn]);
    const call = (k, req = {}) => routes[k][1]({ body: {}, params: {}, query: {}, user: { name: 'ann', role: 'admin' }, ...req }, {});
    for (const k of ['GET /admin/tokens', 'POST /admin/tokens', 'POST /admin/tokens/:id/revoke']) assert.strictEqual(routes[k][0], 'admin', k);
    for (const body of [{ max_uses: 101 }, { max_uses: 0 }, { max_uses: 2.5 }, { max_uses: 'many' }, { ttl_hours: 169 }, { ttl_hours: -1 }]) assert.strictEqual((await call('POST /admin/tokens', { body })).__status, 400, JSON.stringify(body));
    assert.strictEqual(sent.length, 0, 'a refused request never reaches the ingest service');
    answer = () => ({ status: 200, body: { token: 'enr_x', id: 't-1a2b3c4d', max_uses: 25 } });
    const made = await call('POST /admin/tokens', { body: { max_uses: 25, ttl_hours: 8, label: 'laptops', kind: 'generator' } });
    assert.strictEqual(made.token, 'enr_x'); assert.deepStrictEqual(sent[0].body, { kind: 'agent', label: 'laptops', scope: '', ttl_hours: 8, max_uses: 25 });
    assert.deepStrictEqual(entries.at(-1), ['admin.token.create', 't-1a2b3c4d', 'agent, up to 25 device(s), valid 8 h, label: laptops', 'ok']);
    assert.ok(!JSON.stringify(entries).includes('enr_x'), 'the token is never written to the audit log');
    await call('POST /admin/tokens', {}); assert.deepStrictEqual([sent.at(-1).body.max_uses, sent.at(-1).body.ttl_hours], [1, 24], 'defaults: one device, one day');
    answer = () => ({ status: 200, body: { ok: true, uses: 3 } });
    assert.strictEqual((await call('POST /admin/tokens/:id/revoke', { params: { id: '../agents' } })).__status, 400);
    await call('POST /admin/tokens/:id/revoke', { params: { id: 't-1a2b3c4d' } }); assert.deepStrictEqual(entries.at(-1), ['admin.token.revoke', 't-1a2b3c4d', 'after 3 use(s)', 'ok']);
    answer = () => ({ status: 405, body: {} }); const old = await call('GET /admin/tokens'); assert.strictEqual(old.__status, 503); assert.match(old.error, /new ingest image/);
  } finally { global.fetch = realFetch; audit.log = realLog; }
});
