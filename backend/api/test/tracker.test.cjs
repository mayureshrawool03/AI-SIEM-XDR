'use strict';
// Alert tracker (docs/alert-tracker.md): lifecycle, closure rules, second approver, permissions, history chain, Jira queueing. No ClickHouse, no network:
// the routes run against an in-memory stand-in for the handful of queries they issue (the real SQL is checked by test/tracker_live.cjs against a scratch ClickHouse).
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('path');
process.env.JWT_SECRET = 'x'.repeat(40); process.env.ADMIN_PASSWORD = 'Unit-test-pass-1234'; process.env.ANALYST_PASSWORD = 'Unit-test-pass-5678';
process.env.TRACKER_AUDIT_KEY = 'unit-test-key-not-a-secret';
const S = (p) => path.join(__dirname, '..', 'src', p);

// ---- in-memory stand-in for ch.js
const db = { trackers: {}, events: [], outbox: {}, jira: {}, status: [], audit: [], inserted: [] };
const fakeCh = {
  ts: (d) => d.toISOString().replace('T', ' ').replace('Z', ''),
  async insert(table, rows) {
    for (const r of rows) {
      db.inserted.push([table, r]);
      if (table === 'alert_tracker_events') db.events.push({ ...r });
      else if (table === 'jira_outbox') db.outbox[r.dedupe_key] = { ...r };
      else if (table === 'alert_status') db.status.push({ ...r });
      else if (table === 'audit_log') db.audit.push({ ...r });
    }
  },
  async query(sql, p = {}) {
    const s = sql.replace(/\s+/g, ' ');
    if (s.includes('FROM siem.alert_tracker FINAL WHERE alert_id')) return db.trackers[p.id] ? [db.trackers[p.id]] : [];
    if (s.includes('FROM siem.alert_tracker_events WHERE alert_id')) return db.events.filter((e) => e.alert_id === p.id).sort((a, b) => a.seq - b.seq);
    if (s.includes('FROM siem.alert_jira FINAL WHERE alert_id')) return db.jira[p.id] ? [db.jira[p.id]] : [];
    if (s.includes('FROM siem.jira_outbox FINAL WHERE dedupe_key')) return db.outbox[p.k] ? [db.outbox[p.k]] : [];
    if (s.includes('FROM siem.alert_status')) return [{ s: (db.status.filter((x) => x.alert_id === p.id).pop() || {}).status || '' }];
    throw new Error('unexpected query: ' + s.slice(0, 100));
  },
};
{ const f = require.resolve(S('ch')); require.cache[f] = { id: f, filename: f, loaded: true, exports: fakeCh }; }
const auth = require(S('auth')); auth.initUsers();
const audit = require(S('audit'));
const M = require(S('tracker/model'));
const routes = {};
const app = { get: (p, ...a) => { routes['GET ' + p] = a[a.length - 1]; }, post: (p, ...a) => { routes['POST ' + p] = a[a.length - 1]; } };
require(S('routes/tracker'))(app, (perm, fn) => [{ perm }, async (req) => fn(req, {})]);
const U = (name, role) => ({ name, role });
const analyst = U('analyst', 'analyst'), admin = U('admin', 'super_admin'), admin2 = U('admin2', 'admin'), viewer = U('viewer', 'viewer');
const LONG = 'checked the source host and the login history';
const act = (id, user, action, body = {}) => routes['POST /tracker/:id/actions']({ params: { id }, user, query: {}, id: 'rq', ip: '127.0.0.1', body: { action, ...body } });
function reset() { db.trackers = {}; db.events = []; db.outbox = {}; db.jira = {}; db.status = []; db.audit = []; db.inserted = []; }
function track(id, severity) {
  db.trackers[id] = { alert_id: id, severity, alert_ts: '2026-11-27 09:00:00.000' };
  const e = { event_id: 'te-' + id + '-1', alert_id: id, seq: 1, ts: '2026-11-27 09:00:01.000', actor: 'system', actor_type: 'system', role: '', action: 'tracked', from_state: '', to_state: 'tracked', reason: '', note: '', data: '{}', prev_hash: '', hash: '' };
  e.hash = M.chainHash(process.env.TRACKER_AUDIT_KEY, '', e);
  db.events.push(e);
}

test('hash chain: the shared vector is identical to the Python implementation', () => {
  const e = { alert_id: 'al-1', seq: 2, ts: '2026-11-27 10:00:00.123', actor: 'analyst', actor_type: 'user', role: 'analyst', action: 'review', from_state: 'acknowledged', to_state: 'reviewed', reason: '', note: 'looked at it — ünïcode', data: '{}' };
  assert.equal(M.chainHash('k', 'h:abc', e), 'hm:1eeb0f0fa9afe1cefeca541d3d2f8ad428d8aa70ea50e6abf45a603b526aac6c');
  assert.equal(M.chainHash('', 'h:abc', e), 'h:10ca1d3e5418855b27e4ae13db588b50da3f26cc5e9db1bc4828ca91b922f7b3');
});

function chain(actions, key = 'k') {
  const out = []; let prev = '';
  actions.forEach((a, i) => { const e = { alert_id: 'x', seq: i + 1, ts: `2026-11-27 10:00:0${i}.000`, actor: 'u', actor_type: 'user', role: 'analyst', action: a, from_state: '', to_state: '', reason: '', note: 'n' + i, data: '{}', prev_hash: prev }; e.hash = M.chainHash(key, prev, e); prev = e.hash; out.push(e); });
  return out;
}
test('hash chain: edited, removed, forked, forged and re-keyed histories are detected', () => {
  const ok = chain(['tracked', 'acknowledge', 'review']);
  assert.equal(M.verifyChain(ok, 'k').status, 'ok');
  const edited = ok.map((e) => ({ ...e })); edited[1].note = 'changed later';
  assert.equal(M.verifyChain(edited, 'k').status, 'broken');
  const v = M.verifyChain(ok.filter((e) => e.seq !== 2), 'k'); assert.equal(v.status, 'broken'); assert.match(v.problems[0].problem, /missing|does not follow/);
  const forged = ok.map((e) => ({ ...e })); forged[2].hash = 'h:forged';
  assert.equal(M.verifyChain(forged, 'k').status, 'broken');
  assert.equal(M.verifyChain([...ok, { ...ok[1] }], 'k').status, 'broken');
  assert.equal(M.verifyChain(ok, '').status, 'unverifiable');           // keyed history, no key here: say so, never "ok"
  assert.equal(M.verifyChain([], 'k').status, 'empty');
});

test('lifecycle: ticket created, reviewed, action taken and closed are distinct; a Jira link alone is not handling', () => {
  let n = 0;
  const ev = (a, extra = {}) => { n += 1; return { seq: n, ts: '2026-11-27 10:00:0' + n + '.000', actor: 'u', action: a, reason: '', note: 'n', data: '{}', ...extra }; };
  n = 0; assert.equal(M.derive([ev('tracked'), ev('jira_linked'), ev('jira_status_observed', { data: '{"jira_done":true}' })]).state, 'tracked');
  n = 0; assert.equal(M.derive([ev('tracked'), ev('acknowledge')]).state, 'acknowledged');
  n = 0; assert.equal(M.derive([ev('tracked'), ev('acknowledge'), ev('review')]).state, 'reviewed');
  n = 0; assert.equal(M.derive([ev('tracked'), ev('acknowledge'), ev('review'), ev('action')]).state, 'action_taken');
  n = 0; const closed = M.derive([ev('tracked'), ev('review'), ev('close', { reason: 'benign' })]);
  assert.equal(closed.state, 'closed'); assert.equal(closed.closure.reason, 'benign');
  n = 0; const re = M.derive([ev('tracked'), ev('review'), ev('close', { reason: 'benign' }), ev('reopen')]);
  assert.equal(re.state, 'reopened'); assert.equal(re.closure, null);
  n = 0; assert.equal(M.derive([ev('tracked'), ev('review'), ev('close'), ev('reopen'), ev('acknowledge')]).state, 'acknowledged');
});

test('permissions: who may track, close, approve, assign others, dispatch and re-queue', () => {
  const rows = [['alert_track', [0, 1, 1, 1]], ['alert_close', [0, 1, 1, 1]], ['alert_dispatch', [0, 1, 1, 1]], ['alert_assign', [0, 0, 1, 1]], ['alert_close_approve', [0, 0, 1, 1]], ['jira_admin', [0, 0, 1, 1]]];
  for (const [perm, who] of rows) ['viewer', 'analyst', 'admin', 'super_admin'].forEach((r, i) => assert.equal(auth.can(r, perm), !!who[i], `${r} ${perm}`));
});

test('actions: a viewer is refused; a short note is refused; handling states follow the rules', async () => {
  reset(); track('a1', 'high');
  assert.equal((await act('a1', viewer, 'acknowledge')).__status, 403);
  assert.equal((await act('a1', analyst, 'review', { note: 'short' })).__status, 400);
  assert.equal((await act('nope', analyst, 'acknowledge')).__status, 404);
  assert.equal((await act('a1', analyst, 'acknowledge')).state, 'acknowledged');
  assert.equal((await act('a1', analyst, 'acknowledge')).__status, 409);
  assert.equal((await act('a1', analyst, 'close', { reason: 'remediated', note: LONG })).__status, 409);      // no action recorded
  assert.equal((await act('a1', analyst, 'action', { note: 'blocked the address at the firewall' })).state, 'action_taken');
  assert.equal((await act('a1', analyst, 'close', { reason: 'bogus', note: LONG })).__status, 400);
  assert.equal((await act('a1', analyst, 'close', { reason: 'remediated', note: 'blocked and confirmed quiet' })).state, 'closed');
  assert.equal((await act('a1', analyst, 'note', { note: 'later remark' })).ok, true);
  assert.equal((await act('a1', analyst, 'review', { note: LONG })).__status, 409);
  assert.equal((await act('a1', analyst, 'reopen', { note: 'reopening this alert' })).__status, 403);      // reopening needs alert_assign
  assert.equal((await act('a1', admin, 'reopen', { note: 'reopening: new evidence arrived' })).state, 'reopened');
});

test('closure: a review is needed unless the reason says nothing needed handling; accepted_risk needs an owner', async () => {
  reset(); track('a2', 'medium'); track('a3', 'medium'); track('a4', 'medium');
  assert.equal((await act('a2', analyst, 'close', { reason: 'benign', note: LONG })).__status, 409);
  assert.equal((await act('a2', analyst, 'close', { reason: 'duplicate', note: 'same as alert a9 from the same scan' })).state, 'closed');
  await act('a3', analyst, 'review', { note: LONG });
  assert.equal((await act('a3', analyst, 'close', { reason: 'accepted_risk', note: LONG })).__status, 400);
  assert.equal((await act('a3', analyst, 'close', { reason: 'accepted_risk', note: LONG, data: { risk_owner: 'head of IT' } })).state, 'closed');
  assert.equal((await act('a4', analyst, 'request_close', { reason: 'duplicate', note: LONG })).__status, 409);      // only critical alerts use requests
});

test('critical alerts need a second approver and the requester can never be it', async () => {
  reset(); track('c1', 'critical');
  await act('c1', analyst, 'review', { note: LONG });
  assert.equal((await act('c1', analyst, 'close', { reason: 'benign', note: LONG })).__status, 409);
  assert.equal((await act('c1', admin, 'close', { reason: 'benign', note: LONG })).__status, 409);            // not even an administrator closes it alone
  assert.equal((await act('c1', analyst, 'request_close', { reason: 'benign', note: 'confirmed scheduled penetration test' })).ok, true);
  assert.equal((await act('c1', analyst, 'request_close', { reason: 'benign', note: 'confirmed scheduled penetration test' })).__status, 409);   // one request at a time
  assert.equal((await act('c1', analyst, 'approve_close', { note: 'approved by me' })).__status, 403);        // no alert_close_approve
  assert.equal((await act('c1', viewer, 'approve_close', { note: 'approved by viewer' })).__status, 403);
  reset(); track('c2', 'critical');
  await act('c2', admin, 'review', { note: LONG });
  assert.equal((await act('c2', admin, 'request_close', { reason: 'benign', note: 'confirmed scheduled penetration test' })).ok, true);
  const self = await act('c2', admin, 'approve_close', { note: 'approving my own request' });
  assert.equal(self.__status, 403); assert.match(self.error, /second person/);
  assert.equal((await act('c2', admin2, 'reject_close', { note: 'no evidence of the test window' })).ok, true);
  assert.equal((await act('c2', admin, 'request_close', { reason: 'benign', note: 'test window confirmed in the change ticket' })).ok, true);
  assert.equal((await act('c2', admin2, 'approve_close', { note: 'checked the change ticket' })).state, 'closed');
  const ev = db.events.filter((e) => e.alert_id === 'c2' && e.action === 'close')[0];
  const d = JSON.parse(ev.data);
  assert.equal(ev.actor, 'admin2'); assert.equal(d.requested_by, 'admin'); assert.equal(d.approved_by, 'admin2'); assert.equal(ev.reason, 'benign');
});

test('history: every action is appended with actor, role, time and a valid chain; the audit log gets an entry', async () => {
  reset(); track('h1', 'high');
  await act('h1', analyst, 'acknowledge'); await act('h1', analyst, 'review', { note: LONG }); await act('h1', analyst, 'action', { note: 'isolated the host from the network' });
  const ev = db.events.filter((e) => e.alert_id === 'h1');
  assert.deepEqual(ev.map((e) => e.seq), [1, 2, 3, 4]);
  assert.deepEqual(ev.slice(1).map((e) => [e.actor, e.role, e.actor_type]), [['analyst', 'analyst', 'user'], ['analyst', 'analyst', 'user'], ['analyst', 'analyst', 'user']]);
  assert.ok(ev.every((e, i) => i === 0 || e.ts > ev[i - 1].ts), 'timestamps strictly increase');
  assert.equal(M.verifyChain(ev, process.env.TRACKER_AUDIT_KEY).status, 'ok');
  await audit.flush();
  assert.ok(db.audit.some((a) => a.action === 'tracker.review' && a.user === 'analyst' && a.resource === 'h1'));
  db.events[2].note = 'edited after the fact';                           // a history that fails its integrity check refuses further writes
  const r = await act('h1', analyst, 'note', { note: 'another remark here' });
  assert.equal(r.__status, 409); assert.match(r.error, /integrity/);
});

test('the older per-alert status is mirrored, so other pages keep working', async () => {
  reset(); track('m1', 'high');
  await act('m1', analyst, 'acknowledge');
  assert.equal(db.status.pop().status, 'investigating');
  await act('m1', analyst, 'close', { reason: 'duplicate', note: 'same as a1 from this scan' });
  assert.equal(db.status.pop().status, 'false_positive');
});

test('Jira follow-ups: queued only for alerts in the Jira flow, one operation per event, replay-safe keys', async () => {
  reset(); track('j1', 'high'); track('j2', 'high');
  await act('j1', analyst, 'acknowledge');
  assert.deepEqual(Object.keys(db.outbox), []);                                             // not in the Jira flow: nothing queued
  db.outbox['j2:create'] = { dedupe_key: 'j2:create', alert_id: 'j2', kind: 'create', status: 'sent' };
  const r = await act('j2', analyst, 'acknowledge');
  assert.equal(r.jira, 'queued');
  assert.deepEqual(Object.keys(db.outbox).sort(), ['j2:create', 'j2:t2']);
  assert.deepEqual(JSON.parse(db.outbox['j2:t2'].payload), { state: 'acknowledged', seq: 2 });
  await act('j2', analyst, 'review', { note: LONG });
  assert.ok(db.outbox['j2:t3'] && db.outbox['j2:c3']);
  assert.match(JSON.parse(db.outbox['j2:c3'].payload).text, /analyst \(analyst\) recorded a review: checked/);
  assert.equal(db.outbox['j2:t3'].status, 'pending');
});

test('Jira dispatch: needs permission, queues one create, and refuses a second', async () => {
  reset(); track('d1', 'high');
  assert.equal((await act('d1', viewer, 'jira_dispatch')).__status, 403);
  assert.equal((await act('d1', analyst, 'jira_dispatch')).jira, 'queued');
  assert.equal(db.outbox['d1:create'].status, 'pending');
  assert.equal((await act('d1', analyst, 'jira_dispatch')).__status, 409);
  db.outbox['d1:create'].status = 'dead'; db.jira.d1 = { issue_key: 'TST-1' };
  assert.equal((await act('d1', analyst, 'jira_dispatch')).__status, 409);                   // already linked
});

test('assignment: self-assign for analysts, others only for admins, and only to real analyst-or-higher accounts', async () => {
  reset(); track('s1', 'high');
  assert.equal((await act('s1', analyst, 'assign', { data: { assignee: 'analyst' } })).ok, true);
  assert.equal((await act('s1', analyst, 'assign', { data: { assignee: 'admin' } })).__status, 403);
  assert.equal((await act('s1', admin, 'assign', { data: { assignee: 'nobody-here' } })).__status, 400);
  assert.equal((await act('s1', admin, 'assign', { data: { assignee: 'analyst' } })).ok, true);
  assert.equal(M.derive(db.events.filter((e) => e.alert_id === 's1')).assignee, 'analyst');
});

test('SLA hours and overdue', () => {
  assert.deepEqual(M.slaHours({}), { critical: 4, high: 24, medium: 72, low: 168 });
  assert.equal(M.slaHours({ TRACKER_SLA_HOURS: '{"critical":2,"high":"x"}' }).critical, 2);
  assert.equal(M.slaHours({ TRACKER_SLA_HOURS: '{"critical":2,"high":"x"}' }).high, 24);
  assert.equal(M.isOverdue('2000-01-01T00:00:00Z', 'tracked'), true);
  assert.equal(M.isOverdue('2000-01-01T00:00:00Z', 'closed'), false);
});

test('the older status endpoint refuses alerts that are in the tracker, and works unchanged when migration 036 is absent', async () => {
  reset(); track('l1', 'high');
  const sec = {}; const a2 = { get: () => {}, post: (p, ...a) => { sec[p] = a[a.length - 1]; }, put: () => {}, delete: () => {} };
  const f = require.resolve(S('ch'));
  const saved = require.cache[f].exports;
  require.cache[f].exports = { ...fakeCh, async query(sql, p) {
    if (sql.includes('FROM siem.alert_tracker WHERE')) { if (p.id === 'old') throw new Error('clickhouse: ... (UNKNOWN_TABLE)'); return [{ n: db.trackers[p.id] ? 1 : 0 }]; }
    if (sql.includes('FROM siem.alerts')) return [{ n: 1 }];
    return [{ a: '' }];
  } };
  try {
    require(S('routes/security'))(a2, (perm, fn) => [{ perm }, async (req) => fn(req, {})]);
    const blocked = await sec['/alerts/:id/status']({ params: { id: 'l1' }, body: { status: 'resolved' }, user: analyst, query: {} });
    assert.equal(blocked.__status, 409);
    const legacy = await sec['/alerts/:id/status']({ params: { id: 'old' }, body: { status: 'investigating' }, user: analyst, query: {} });
    assert.deepEqual(legacy, { ok: true });
  } finally { require.cache[f].exports = saved; }
});
