'use strict';
// Live check of the tracker API routes against a REAL ClickHouse that has migrations 001 and 036 and the records created by backend/tests/alert_tracker_live.py.
// Run:  CLICKHOUSE_URL=http://127.0.0.1:19123 CH_API_USER=default node backend/api/test/tracker_live.cjs
// Not collected by `node --test test/*.test.cjs` (the name does not end in .test.cjs). No Express, no network beyond ClickHouse.
process.env.JWT_SECRET = 'x'.repeat(40); process.env.ADMIN_PASSWORD = 'Live-check-pass-1234'; process.env.ANALYST_PASSWORD = 'Live-check-pass-5678'; process.env.TRACKER_AUDIT_KEY = 'live-check-key-not-a-secret';
const path = require('path');
const src = (p) => require(path.join(__dirname, '..', 'src', p));
const auth = src('auth'); auth.initUsers();
const M = src('tracker/model');
const routes = {};
const app = { get: (p, ...a) => { routes['GET ' + p] = a[a.length - 1]; }, post: (p, ...a) => { routes['POST ' + p] = a[a.length - 1]; } };
const h = (perm, fn) => [perm, async (req) => fn(req)];
// the real h wraps fn in (req, res); our stub returns the handler as the last element
src('routes/tracker')(app, (perm, fn) => [{ perm }, async (req) => { const r = await fn(req, {}); return r; }]);
const ch = src('ch');
const user = (name, role) => ({ name, role });
const call = async (key, req) => routes[key]({ query: {}, body: {}, params: {}, id: 'live', ip: '127.0.0.1', ...req });
let bad = 0;
const ok = (name, cond, extra) => { console.log((cond ? 'PASS ' : 'FAIL ') + name + (!cond && extra !== undefined ? ' ' + JSON.stringify(extra) : '')); if (!cond) bad++; };
const act = (id, u, action, body = {}) => call('POST /tracker/:id/actions', { params: { id }, user: u, body: { action, ...body } });

(async () => {
  const analyst = user('analyst', 'analyst'), admin = user('admin', 'super_admin'), viewer = user('viewer', 'viewer');
  const long = 'x checked the source host and the logins';
  let r = await call('GET /tracker', { user: viewer });
  ok('list: open view shows the tracked alerts, all in state tracked', r.total >= 2 && r.rows.every((x) => x.state === 'tracked'), r);
  ok('list: a linked Jira issue does not change the state', r.rows.some((x) => x.jira === 'linked') && r.rows.every((x) => x.state === 'tracked'));

  r = await act('al-high', viewer, 'acknowledge'); ok('viewer cannot acknowledge (403)', r.__status === 403, r);
  r = await act('al-high', analyst, 'close', { reason: 'remediated', note: long }); ok('cannot close a never-reviewed alert as remediated (409)', r.__status === 409, r);
  r = await act('al-high', analyst, 'acknowledge'); ok('analyst acknowledges', r.ok && r.state === 'acknowledged', r);
  r = await act('al-high', analyst, 'review', { note: 'short' }); ok('a review needs a real note (400)', r.__status === 400, r);
  r = await act('al-high', analyst, 'review', { note: long }); ok('analyst reviews', r.ok && r.state === 'reviewed', r);
  r = await act('al-high', analyst, 'close', { reason: 'remediated', note: long }); ok('remediated needs a recorded action (409)', r.__status === 409, r);
  r = await act('al-high', analyst, 'action', { note: 'blocked the source address at the firewall' }); ok('analyst records an action', r.ok && r.state === 'action_taken', r);
  r = await act('al-high', analyst, 'assign', { data: { assignee: 'admin' } }); ok('analyst cannot assign to someone else (403)', r.__status === 403, r);
  r = await act('al-high', admin, 'assign', { data: { assignee: 'analyst' } }); ok('admin assigns to an analyst', r.ok, r);
  r = await act('al-high', analyst, 'close', { reason: 'remediated', note: 'blocked the address and confirmed no further attempts' }); ok('high alert: analyst closes directly with a reason', r.ok && r.state === 'closed', r);
  r = await act('al-high', analyst, 'acknowledge'); ok('a closed alert accepts no more handling (409)', r.__status === 409, r);

  // critical: second approver
  r = await act('al-crit', analyst, 'close', { reason: 'benign', note: long }); ok('critical: direct close refused (409)', r.__status === 409, r);
  r = await act('al-crit', analyst, 'review', { note: long }); ok('critical: review', r.ok, r);
  r = await act('al-crit', analyst, 'request_close', { reason: 'benign', note: 'scheduled penetration test from the security team' }); ok('critical: analyst requests closure', r.ok && r.state === 'reviewed', r);
  r = await act('al-crit', analyst, 'approve_close', { note: 'approved by me' }); ok('requester cannot approve own request (403)', r.__status === 403, r);
  r = await act('al-crit', user('admin2', 'admin'), 'reject_close', { note: 'no evidence of the test window' }); ok('second person can reject', r.ok, r);
  r = await act('al-crit', analyst, 'request_close', { reason: 'benign', note: 'test window confirmed by the change ticket' }); ok('a new request after rejection', r.ok, r);
  r = await act('al-crit', user('admin2', 'admin'), 'approve_close', { note: 'checked the change ticket' }); ok('second person approves: alert closed', r.ok && r.state === 'closed', r);

  const d = await call('GET /tracker/:id', { params: { id: 'al-crit' }, user: viewer });
  ok('detail: history chain verifies', d.chain.status === 'ok' && d.chain.checked === d.events.length, d.chain);
  ok('detail: closure names the requester and the approver', d.derived.closure && d.derived.closure.requested_by === 'analyst' && d.derived.closure.approved_by === 'admin2', d.derived.closure);
  ok('detail: SQL state equals JS-derived state', d.state === 'closed');
  const list = await call('GET /tracker', { user: viewer, query: { view: 'closed' } });
  ok('list: SQL state parity for both closed alerts', list.rows.length === 2 && list.rows.every((x) => x.state === 'closed'), list.rows.map((x) => x.state));
  ok('legacy mirror rows were written', (await ch.query("SELECT count() AS n FROM siem.alert_status WHERE note LIKE 'tracker:%'"))[0].n > 0);
  const rep = await call('GET /tracker-report', { user: viewer });
  ok('report: monthly counts and handling times come back', rep.monthly_handled.length >= 1 && rep.handling_times.length >= 1 && rep.current.closed === 2, rep.current);
  const he = await call('GET /tracker-health', { user: viewer });
  ok('health: shows the sync state the worker recorded', he.sync && he.sync.state === 'ok' && he.tracked_alerts >= 3, he);
  const ver = await call('GET /tracker-verify', { user: viewer });
  ok('verify: every chain intact', ver.broken.length === 0 && ver.ok === ver.checked, ver);
  // tamper: rewrite one note in place (as a database administrator could) and the check must notice
  await ch.insert('alert_tracker_events', [{ ...(await ch.query("SELECT * FROM siem.alert_tracker_events WHERE alert_id = 'al-high' AND action = 'action'"))[0], note: 'changed later', hash: 'h:forged' }]);
  const ver2 = await call('GET /tracker-verify', { user: viewer });
  ok('verify: an edited / duplicated event is detected', ver2.broken.some((b) => b.alert_id === 'al-high'), ver2);
  r = await act('al-high', admin, 'reopen', { note: 'should be refused: history failed its check' }); ok('a broken history refuses further writes (409)', r.__status === 409, r);
  console.log(bad ? 'FAILED: ' + bad : 'all live API checks passed'); process.exit(bad ? 1 : 0);
})().catch((e) => { console.error('ERROR', e); process.exit(2); });
