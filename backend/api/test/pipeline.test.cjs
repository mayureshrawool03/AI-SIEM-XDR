'use strict';
// Pipeline service states (routes/admin.js), moved links, and the logging of the old deployment routes
const test = require('node:test');
const assert = require('node:assert');
const { serviceStates } = require('../src/routes/admin');

const ready = (status, body) => ({ ok: status === 200, status, body });
const noAnswer = { ok: false, error: 'TimeoutError' };
const aiUp = { ok: true, status: 200, body: { status: 'ok', enabled: true } };

test('Kafka is up or down only when the ingest service tested it; otherwise it is unknown', () => {
  const s = (chOk, r, ai = aiUp) => serviceStates(chOk, r, ai);
  assert.deepStrictEqual(s(true, ready(200, { status: 'ready' })), { clickhouse: 'up', ingest: 'up', kafka: 'up', ai: 'up' });
  assert.deepStrictEqual(s(true, ready(503, { status: 'kafka_unavailable' })), { clickhouse: 'up', ingest: 'up', kafka: 'down', ai: 'up' });
  assert.deepStrictEqual(s(false, noAnswer), { clickhouse: 'down', ingest: 'down', kafka: 'unknown', ai: 'up' });
  for (const r of [ready(404, {}), ready(502, {}), ready(503, {})]) assert.deepStrictEqual([s(true, r).ingest, s(true, r).kafka], ['unknown', 'unknown'], String(r.status));
  assert.strictEqual(s(true, noAnswer, noAnswer).ai, 'down'); assert.strictEqual(s(true, noAnswer, { ok: false, status: 500, body: {} }).ai, 'unknown'); assert.strictEqual(s(true, noAnswer, { ok: true, status: 200, body: { enabled: false } }).ai, 'off');
  assert.strictEqual(serviceStates(true, noAnswer, noAnswer, true).ai, 'off', 'disabled in the API settings is not an outage');
});

test('recommendations link to the Response Actions page', () => { assert.strictEqual(require('../src/recommend/model').LINK.response(), '#/response'); });

test('each use of an old deployment route is logged without the request body; routes the console uses are not', async () => {
  const routes = {}; const add = (m) => (p, ...f) => { routes[m + ' ' + p] = f; };
  require('../src/routes/deployments')({ get: add('GET'), post: add('POST') }, (perm, fn) => [fn]);
  const lines = []; const real = console.warn; console.warn = (x) => lines.push(String(x));
  try {
    for (const key of ['GET /deployments/meta', 'GET /deployments/targets', 'POST /deployments/target', 'POST /deployments/plan', 'GET /deployments']) {
      try { await routes[key][0]({ user: { name: 'ann\nforged', role: 'admin' }, headers: { 'user-agent': 'curl/8' }, body: { address: 'secret-host', token: 'tok-123' }, query: {}, params: {} }, {}); } catch { /* the handlers need services that are not here; the log line is written first */ }
    }
  } finally { console.warn = real; }
  const used = lines.filter((l) => l.includes('legacy_route_used')).map((l) => JSON.parse(l));
  assert.deepStrictEqual(used.map((u) => u.route), ['/deployments/meta', '/deployments/targets', '/deployments/target', '/deployments/plan']);
  assert.deepStrictEqual([used[0].user, used[0].agent], ['annforged', 'curl/8']); assert.doesNotMatch(lines.join(''), /secret-host|tok-123/);
});
