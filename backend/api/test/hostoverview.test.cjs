'use strict';
const test = require('node:test'); const assert = require('node:assert'); const path = require('path');
const SRC = path.join(__dirname, '..', 'src');
const ov = require(path.join(SRC, 'hostoverview'));
const NOW = Date.parse('2026-11-25T10:00:00Z');
const row = (over = {}) => ({ agent_id: 'ag-1', agent_version: '1.2.0', agent_runtime: 'CPython 3.9', agent_type: 'agent', collector: 'siem-agent-py', os_family: 'linux', os_arch: 'x86_64', has_uptime: 1, uptime_s: '60', has_collectors: 1, collectors: ['logs', 'inventory'], stats: '{"sent_events":5,"send_failures":0,"last_error":""}', has_tls: 1, tls_enabled: 1, reported_ts: '2026-11-25 09:59:00.000', ...over });
const base = (over = {}) => ({ report: ov.shapeAgentReport(row()), reportState: 'ok', lastHeartbeat: '2026-11-25 09:59:00.000', sources: [], statusText: {}, rejected: { n: 0, reasons: [], newest: null }, types: [], failed: [], now: NOW, ...over });

test('agent report: fields the agent did not send are null, never 0 or false', () => {
  const r = ov.shapeAgentReport(row({ has_uptime: 0, uptime_s: 0, has_collectors: 0, collectors: [], has_tls: 0, tls_enabled: 0, stats: '{}', os_arch: '' }));
  assert.deepStrictEqual([r.uptime_s, r.collectors, r.tls_enabled, r.os_arch, r.stats.send_failures, r.stats.last_error], [null, null, null, null, null, null]);
  assert.strictEqual(ov.shapeAgentReport(undefined), null);
  assert.strictEqual(ov.shapeAgentReport(row({ stats: 'not json' })).stats.sent_events, null);
});

test('data types: enabled is not the same as received, and unknown settings are not guessed', () => {
  const rec = { logs: { n: 4, newest: '2026-11-25 09:00:00.000' }, fim: { n: 0, newest: '1970-01-01 00:00:00.000' }, software: { n: 0, newest: '1970-01-01 00:00:00.000' }, processes: { n: 9, newest: '2026-11-25 09:00:00.000' }, connections: undefined };
  const by = (report) => Object.fromEntries(ov.dataTypes(report, rec, [{ k: 'log', n: 4 }, { k: 'container.runtime', n: 2, newest: '2026-11-25 08:00:00.000' }]).map((t) => [t.id, t]));
  const known = by(ov.shapeAgentReport(row()));
  assert.deepStrictEqual(['logs', 'fim', 'software', 'processes', 'connections'].map((k) => known[k].status), ['received', 'not_enabled', 'enabled_no_records', 'received', 'unavailable']);
  assert.strictEqual(known.software.newest, null);                         // 1970 means never
  assert.strictEqual(known.connections.records, null);                     // could not be read: not zero
  assert.deepStrictEqual([known['container.runtime'].status, known['container.runtime'].agent], ['received', 'not_in_heartbeat']);
  const unknown = by(null);
  assert.deepStrictEqual([unknown.fim.agent, unknown.fim.status, unknown.software.status], ['unknown', 'no_records', 'no_records']);
});

test('issues: permission and error states are explained, with the agent’s own detail', () => {
  const out = ov.issues(base({ statusText: { permission_denied: 'The agent is not allowed to read this source.' }, sources: [
    { id: 'a', channel: '/var/log/auth.log', status: 'permission_denied', detail: 'Permission denied: /var/log/auth.log', reported: true, parse_failures: 0 },
    { id: 'b', channel: 'journal', status: 'healthy', detail: '', reported: true, parse_failures: 3 }, { id: 'c', channel: 'x', status: 'not_applicable', parse_failures: 0 }] }));
  assert.strictEqual(out.complete, true);
  assert.deepStrictEqual(out.items.map((i) => i.severity), ['error', 'warning']);
  assert.match(out.items[0].title, /auth\.log.*permission denied/);
  assert.deepStrictEqual([out.items[0].explanation, out.items[0].detail, out.items[0].from], ['The agent is not allowed to read this source.', 'Permission denied: /var/log/auth.log', 'agent']);
});

test('issues: delivery counters and a silent agent', () => {
  const report = ov.shapeAgentReport(row({ stats: '{"dropped_events":2,"rejected_events":1,"send_failures":4,"last_error":"HTTP 503"}', reported_ts: '2026-11-25 08:00:00.000' }));
  const out = ov.issues(base({ report, lastHeartbeat: '2026-11-25 08:00:00.000', rejected: { n: 3, reasons: [{ n: 3, reason: 'schema' }], newest: null } }));
  assert.match(out.items.map((i) => i.title).join(' | '), /not checked in.*|discarded 2/s);
  assert.strictEqual(out.items.filter((i) => i.severity === 'error').length, 2);
  assert.ok(out.items.some((i) => i.detail === 'Most recent error: HTTP 503') && out.items.some((i) => i.detail === '3 × schema'));
});

test('issues: failures counted in a heartbeat that arrived are history, not a warning', () => {
  const only = (stats) => ov.issues(base({ report: ov.shapeAgentReport(row({ stats: JSON.stringify(stats) })) })).items;
  const two = only({ send_failures: 2, last_error: 'URLError' });
  assert.deepStrictEqual(two.map((i) => [i.severity, i.detail]), [['info', 'Most recent error: URLError']]);          // one note, not two warnings
  assert.match(two[0].title, /2 send attempt.*delivery has worked since/);
  assert.deepStrictEqual(only({ send_failures: 0, last_error: 'URLError' }).map((i) => i.severity), ['info']);
  assert.deepStrictEqual(only({ send_failures: 0, last_error: '' }), []);
  for (const code of ['HTTP 400', 'HTTP 413', 'HTTP 422']) assert.deepStrictEqual(only({ last_error: code }).map((i) => i.severity), ['warning'], code);       // that batch is never sent again
  // an agent that has gone quiet is still an error, whatever its old counters say
  const silent = ov.issues(base({ lastHeartbeat: '2026-11-25 08:00:00.000' })).items;
  assert.strictEqual(silent[0].severity, 'error');
});

test('resource readings: each platform state is told apart, and only numbers get through', () => {
  const shape = (over) => ov.shapeAgentReport(row(over)).metrics;
  assert.strictEqual(ov.shapeAgentReport(row()).metrics.state, 'column_missing');                 // migration 023 not applied: the row has no column
  assert.strictEqual(shape({ metrics: '' }).state, 'not_sent');
  assert.strictEqual(shape({ metrics: '{"disabled":true}' }).state, 'disabled');
  const m = shape({ metrics: JSON.stringify({ cpu: { percent: 12.5, cores: 'eight', load1: -1 }, memory: { total_bytes: 100, used_bytes: 40 }, errors: { disk: 'OSError: denied' } }) });
  assert.deepStrictEqual([m.state, m.cpu, m.memory.used_bytes, m.disk, m.network, m.errors.disk], ['reported', { percent: 12.5 }, 40, null, null, 'OSError: denied']);
  const items = ov.issues(base({ report: ov.shapeAgentReport(row({ metrics: JSON.stringify({ errors: { disk: 'OSError: denied' } }) })) })).items;
  assert.deepStrictEqual([items[0].severity, items[0].title, items[0].detail], ['warning', 'The agent could not read disk usage', 'OSError: denied']);
});

test('issues: whenever something cannot be checked the result is incomplete', () => {
  for (const over of [{ report: null, reportState: 'not_installed' }, { report: null, reportState: 'none' }, { report: null, reportState: 'error' }, { sources: null }, { rejected: null }, { failed: ['Recent alerts'] }, { types: [{ status: 'unavailable', label: 'x' }] }]) {
    assert.strictEqual(ov.issues(base(over)).complete, false, JSON.stringify(over));
  }
  assert.deepStrictEqual(ov.issues(base()), { items: [], complete: true });
});

// ---- the route, with a stand-in database
const ch = require(path.join(SRC, 'ch'));
function route() { const t = {}; const app = { get: (p, ...fns) => { t[p] = fns[fns.length - 1]; }, post: () => {} }; require(path.join(SRC, 'routes', 'hosts'))(app, (perm, fn, o) => [o ? Object.assign(fn, { opts: o, perm }) : Object.assign(fn, { perm })]); return t['/hosts/:id/overview']; }
const ASSET = { asset_id: 'a1', hostname: 'web-01', agent_id: 'ag-1', ips: ['10.0.0.1'], last_seen: '2026-11-25 09:59:00.000', last_heartbeat: '1970-01-01 00:00:00.000', last_inventory: '1970-01-01 00:00:00.000', os_name: 'Ubuntu' };

test('route: unknown host is a 404', async () => {
  ch.query = async () => [];
  assert.strictEqual((await route()({ params: { id: 'nope' }, query: {} })).__status, 404);
});

test('route: needs only read permission; parts that fail are marked unavailable, not empty; a missing table is named', async () => {
  ch.query = async (sql) => {
    if (/FROM siem\.assets/.test(sql)) return [ASSET];
    if (/siem\.agent_status/.test(sql)) throw new Error('clickhouse: Code: 60. DB::Exception: Unknown table (UNKNOWN_TABLE)');
    if (/FROM siem\.alerts/.test(sql)) throw new Error('clickhouse: Code: 241. memory');
    return /count\(\) AS n/.test(sql) ? [{ n: 0, newest: '1970-01-01 00:00:00.000' }] : [];
  };
  const quiet = console.error; console.error = () => {};
  const fn = route(); const out = await fn({ params: { id: 'a1' }, query: { range: '24h' } }); console.error = quiet;
  assert.strictEqual(fn.perm, 'read');
  assert.strictEqual(out.agent.report_state, 'not_installed');
  assert.strictEqual(out.activity.alerts, null);
  assert.deepStrictEqual([out.activity.events, out.activity.changes], [[], []]);
  assert.strictEqual(out.identity.last_heartbeat, null);
  assert.strictEqual(out.issues.complete, false);
  assert.ok(out.issues.items.some((i) => /Recent alerts could not be loaded/.test(i.title)));
});
