'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { sourceStatus, lags } = require('../src/routes/syslogs')._pure;

const NOW = Date.parse('2026-11-26T06:00:00Z');
const health = { state: 'ok', events: 50, last_poll_ts: '2026-11-26 05:59:00.000' };
const row = (o) => ({ n: 100, lag_p95_s: 7200, recent_n: 10, recent_lag_p95_s: 120, ...o });

test('a backlog delivered earlier does not keep a source lagging; a delay now does', () => {
  assert.strictEqual(sourceStatus(health, row({}), NOW, 1), 'healthy');
  assert.strictEqual(sourceStatus(health, row({ recent_lag_p95_s: 900 }), NOW, 1), 'lagging');
  assert.strictEqual(sourceStatus(health, row({ recent_n: 0, recent_lag_p95_s: null }), NOW, 1), 'healthy', 'nothing stored recently: no delay to judge');
  assert.deepStrictEqual([lags(row({})).lag_p95_s, lags(row({})).lag_p95_24h_s, lags(row({ recent_n: 0, recent_lag_p95_s: NaN })).lag_p95_s, lags(null).lag_p95_24h_s], [120, 7200, null, null]);
});

test('a silent agent is stale whatever the delay figures say', () => {
  assert.strictEqual(sourceStatus(health, row({}), NOW, 21), 'stale');
  assert.strictEqual(sourceStatus({ ...health, last_poll_ts: '2026-11-26 05:35:00.000' }, row({}), NOW, 1), 'stale');
});

test('every setting the coverage queries use is passed to them', async () => {
  const ch = require('../src/ch');
  const real = ch.query; const calls = [];
  ch.query = async (sql, params) => { calls.push({ sql, params: params || {} }); return []; };
  try {
    const mod = require('../src/routes/syslogs'); mod({ get() {}, post() {} }, (perm, fn) => [perm, fn]);
    for (const query of [{}, { asset: 'a1', os: 'macos' }]) await mod.coverage({ query, user: { name: 't', role: 'admin' } });
  } finally { ch.query = real; }
  assert.ok(calls.length >= 8);
  for (const c of calls) for (const [, name] of c.sql.matchAll(/\{(\w+):[A-Za-z0-9()]+\}/g)) assert.ok(name in c.params, `${name} is used but not passed`);
});
