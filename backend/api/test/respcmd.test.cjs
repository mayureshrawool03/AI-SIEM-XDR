'use strict';
// Dispatching an approved host-triage command (src/respcmd.js, routes/response.js, docs/response-channel-design.md). ClickHouse, the signer and ingest are faked so every failure path can be forced;
// what the SIGNER decides is tested in backend/tests/test_signer.py, what ingest does in backend/tests/test_respqueue.py, and the real chain in backend/tests/response_dispatch_live.py.
const test = require('node:test');
const assert = require('node:assert');
const path = require('path');
const SRC = path.join(__dirname, '..', 'src');
const R = require(path.join(SRC, 'respcmd'));
const auth = require(path.join(SRC, 'auth'));

const T0 = Date.parse('2026-11-27T10:00:00Z');
const sec = (ms) => Math.floor(ms / 1000);
const tsOf = (d) => d.toISOString().replace('T', ' ').replace('Z', '');
const epoch = (s) => Date.parse(String(s).replace(' ', 'T') + 'Z') / 1000;

function world(over = {}) {
  const w = { now: T0, actions: new Map(), cmds: new Map(), audit: [], calls: [], signerReply: null, ingestReply: null, ingestStates: new Map(), assets: new Map([['a-host1', { asset_id: 'a-host1', hostname: 'web-1', kind: 'host' }], ['a-k8s', { asset_id: 'a-k8s', hostname: 'c1', kind: 'k8s_cluster' }]]), failCmdInsert: false, ...over };
  w.actions.set('RA-0123456789', { action_id: 'RA-0123456789', action: 'collect_triage', target: 'a-host1', status: 'approved', requested_by: 'alice', decided_by: 'bob', completed_by: '', outcome_note: '' });
  const ch = {
    ts: tsOf,
    async query(sql, p = {}) {
      if (/FROM siem\.response_actions/.test(sql)) return w.actions.has(p.id) ? [w.actions.get(p.id)] : [];
      if (/FROM siem\.assets/.test(sql)) return w.assets.has(p.id) ? [w.assets.get(p.id)] : [];
      if (/FROM siem\.events/.test(sql)) { w.eventQueries = (w.eventQueries || []).concat([{ sql, p }]); const lim = Number((sql.match(/LIMIT (\d+)$/) || [])[1]); return (w.events || []).filter((e) => { try { return JSON.parse(e.data).cmd_id === p.c; } catch (x) { return false; } }).slice(0, lim); }
      if (/FROM siem\.response_commands/.test(sql)) {
        const rows = [...w.cmds.values()].map((r) => ({ ...r, issued: epoch(r.issued_ts), not_after: epoch(r.not_after_ts) }));
        if (/state IN/.test(sql)) return rows.filter((r) => ['signed', 'queued', 'delivered', 'push_failed'].includes(r.state) && (!p.a || r.action_id === p.a));
        return rows.filter((r) => r.action_id === p.a);
      }
      throw new Error('unexpected query ' + sql.slice(0, 60));
    },
    async insert(table, rows) {
      if (table !== 'response_commands') throw new Error('unexpected table ' + table);
      if (w.failCmdInsert) throw new Error('clickhouse down');
      for (const r of rows) { const old = w.cmds.get(r.cmd_id) || {}; w.cmds.set(r.cmd_id, { ...old, ...Object.fromEntries(Object.entries(r).filter(([, v]) => v !== undefined)) }); }
    },
  };
  const deps = {
    ch, now: () => w.now, audit: { log: (req, action, resource, detail, outcome = 'ok') => w.audit.push({ action, resource, detail, outcome }) }, enabled: () => w.enabled !== false,
    async signer(method, p, body) { w.calls.push(['signer', method, p, body]); if (w.signerThrows) throw new Error('down'); return w.signerReply ? w.signerReply(body) : { status: 200, body: signed(w, body) }; },
    async ingest(method, p, body) {
      w.calls.push(['ingest', method, p, body]); if (w.ingestThrows) throw new Error('down');
      if (w.ingestReply) { const r = w.ingestReply(method, p, body); if (r) return r; }
      if (method === 'POST' && p === '/v1/admin/commands') { w.queued = body.command; return { status: 200, body: { state: 'queued', cmd_id: body.command.envelope.cmd_id, created: true } }; }
      if (method === 'GET' && p.startsWith('/v1/admin/commands?cmd_id=')) { const id = decodeURIComponent(p.split('=')[1]); return { status: 200, body: { command: w.ingestStates.get(id) || null } }; }
      if (method === 'GET' && p === '/v1/admin/responders') return { status: 200, body: { responders: w.responders || [] } };
      if (method === 'POST' && p === '/v1/admin/tokens') return { status: 200, body: { token: 'enr_SECRETTOKEN', expires: 1, id: 't-1' } };
      return { status: 404, body: {} };
    },
  };
  const putAction = async (row) => { w.actions.set(row.action_id, row); };
  w.svc = R.create(deps, putAction); w.deps = deps;
  return w;
}
function signed(w, body) {
  const issued = sec(w.now); const id = 'ab'.repeat(16);
  return { v: 1, key_id: '0123456789abcdef', sig: 'A'.repeat(86) + '==', envelope: { v: 1, cmd_id: id, action: 'collect_triage', params: body.params || { sections: ['processes'] }, agent_id: 'ag-resp1', asset_id: 'a-host1', action_id: body.action_id, issued_at: issued, not_after: issued + 300,
    nonce: 'cd'.repeat(16), requested_by: 'alice', approved_by: 'bob', dispatched_by: body.dispatcher, key_id: '0123456789abcdef' } };
}
const REQ = { user: { name: 'carol', role: 'super_admin' } };
const go = (w, body = { confirm: 'a-host1' }, id = 'RA-0123456789') => w.svc.dispatch(REQ, id, body);
const callsTo = (w, who) => w.calls.filter((c) => c[0] === who);
const CMD = 'ab'.repeat(16);

// ------------------------------------------------------------------ who may
test('dispatch needs its own permission, held by super_admin only; approving does not imply it', () => {
  for (const role of ['viewer', 'analyst', 'admin']) assert.strictEqual(auth.can(role, 'dispatch_response'), false, role);
  assert.strictEqual(auth.can('super_admin', 'dispatch_response'), true);
  assert.strictEqual(auth.can('admin', 'approve_response'), true, 'approval is a different permission');
  const routes = {}; const mk = (perm, fn) => [Object.assign(fn, { perm })];
  require(path.join(SRC, 'routes', 'response'))({ get: (p, f) => { routes['GET ' + p] = f; }, post: (p, f) => { routes['POST ' + p] = f; } }, mk);
  assert.strictEqual(routes['POST /response/actions/:id/dispatch'].perm, 'dispatch_response');
  assert.strictEqual(routes['POST /response/responders/token'].perm, 'dispatch_response');
  assert.strictEqual(routes['GET /response/actions/:id/command'].perm, 'read');
  assert.strictEqual(routes['GET /response/channel'].perm, 'read');
  assert.strictEqual(routes['GET /response/responders'].perm, 'admin');
  assert.strictEqual(routes['POST /response/actions/:id/decide'].perm, 'approve_response');
});

test('host triage is a high-impact action, so it needs a second person even before dispatch', () => {
  const { CATALOG } = require(path.join(SRC, 'routes', 'response'));
  assert.strictEqual(CATALOG.collect_triage.impact, 'high'); assert.strictEqual(CATALOG.collect_triage.target, 'asset');
  assert.notStrictEqual(CATALOG.collect_forensics.impact, 'high', 'the existing manual action is unchanged');
  assert.ok(/'requested', 'approved', 'dispatched'/.test(require('fs').readFileSync(path.join(SRC, 'routes', 'response.js'), 'utf8')), 'an action in flight blocks a duplicate request');
});

// ------------------------------------------------------------------ dispatch
test('an approved action is signed by the signer, recorded, queued and shown as dispatched', async () => {
  const w = world(); const r = await go(w);
  assert.strictEqual(r.ok, true); assert.strictEqual(r.command.state, 'queued'); assert.strictEqual(r.command.cmd_id, CMD);
  const [s] = callsTo(w, 'signer'); assert.deepStrictEqual(s[3], { action_id: 'RA-0123456789', dispatcher: 'carol' }, 'the signer is told who dispatches; no parameters unless asked');
  assert.deepStrictEqual(w.queued.envelope.cmd_id, CMD);
  assert.strictEqual(w.cmds.get(CMD).state, 'queued'); assert.strictEqual(JSON.parse(w.cmds.get(CMD).wire).sig, 'A'.repeat(86) + '==');
  assert.strictEqual(w.actions.get('RA-0123456789').status, 'dispatched');
  const a = w.audit.find((x) => x.action === 'response.dispatch'); assert.ok(a.detail.includes(CMD) && a.detail.includes('approved by bob') && !a.detail.includes('AAAA'), a.detail); assert.strictEqual(a.outcome, 'ok');
});

test('chosen sections are passed to the signer', async () => {
  const w = world(); await go(w, { confirm: 'a-host1', sections: ['processes', 'sockets'] });
  assert.deepStrictEqual(callsTo(w, 'signer')[0][3].params, { sections: ['processes', 'sockets'] });
  for (const bad of ['x', [], [1], Array(17).fill('a')]) assert.strictEqual((await go(world(), { confirm: 'a-host1', sections: bad })).__status, 400);
});

test('the kill switch stops everything before the signer or the queue is touched', async () => {
  const w = world({ enabled: false }); const r = await go(w);
  assert.deepStrictEqual([r.__status, r.code], [503, 'dispatch_disabled']); assert.strictEqual(w.calls.length, 0); assert.strictEqual(w.cmds.size, 0);
});

test('only an approved collect_triage with the typed host id goes anywhere', async () => {
  let w = world(); w.actions.get('RA-0123456789').action = 'kill_process';
  assert.deepStrictEqual([(await go(w)).code, w.calls.length], ['action_not_supported', 0]);
  w = world(); assert.deepStrictEqual([(await go(w, { confirm: 'web-1' })).code, (await go(w, {})).code, (await go(w, null)).code, w.calls.length], ['bad_confirm', 'bad_confirm', 'bad_confirm', 0]);
  for (const st of ['requested', 'rejected', 'completed', 'cancelled', 'failed']) { w = world(); w.actions.get('RA-0123456789').status = st; const r = await go(w); assert.deepStrictEqual([r.__status, r.code, w.calls.length], [409, 'not_approved', 0], st); }
  w = world(); assert.strictEqual((await go(w, { confirm: 'x' }, 'RA-FFFFFFFFFF')).__status, 404);
});

test('whatever the signer refuses is passed on with its own code, nothing is recorded and the attempt is audited', async () => {
  for (const [st, code] of [[403, 'self_approved'], [403, 'dispatcher_is_approver'], [409, 'already_dispatched'], [409, 'no_responder'], [409, 'approval_stale'], [429, 'rate_limited'], [503, 'dispatch_disabled'], [404, 'not_found'], [400, 'bad_params']]) {
    const w = world({ signerReply: () => ({ status: st, body: { error: 'because ' + code, code } }) }); const r = await go(w);
    assert.deepStrictEqual([r.__status, r.code], [st, code]); assert.strictEqual(w.cmds.size, 0); assert.strictEqual(callsTo(w, 'ingest').length, 0);
    assert.strictEqual(w.audit[0].outcome, 'denied'); assert.ok(w.audit[0].detail.includes(code)); assert.strictEqual(w.actions.get('RA-0123456789').status, 'approved');
  }
  let w = world({ signerReply: () => ({ status: 500, body: {} }) }); assert.strictEqual((await go(w)).__status, 502);
  w = world({ signerThrows: true }); const r = await go(w); assert.deepStrictEqual([r.__status, r.code], [503, 'signer_unreachable']); assert.strictEqual(w.audit[0].outcome, 'error');
  w = world({ signerReply: () => ({ status: 200, body: { envelope: null } }) }); assert.strictEqual((await go(w)).__status, 502, 'a 200 without a command is not a command');
});

test('a command that cannot be recorded is not sent', async () => {
  const w = world({ failCmdInsert: true }); const r = await go(w);
  assert.deepStrictEqual([r.__status, r.code], [500, 'record_failed']); assert.strictEqual(callsTo(w, 'ingest').length, 0); assert.strictEqual(w.audit[0].outcome, 'error');
});

test('if the queue is down the signed command is kept and the SAME command is retried; nothing is signed twice', async () => {
  const w = world({ ingestThrows: true }); let r = await go(w);
  assert.deepStrictEqual([r.__status, r.code], [502, 'queue_failed']); assert.strictEqual(w.cmds.get(CMD).state, 'push_failed'); assert.strictEqual(w.actions.get('RA-0123456789').status, 'approved');
  assert.ok(/within \d+ seconds/.test(r.error));
  w.ingestThrows = false; w.now += 60 * 1000; r = await go(w);
  assert.strictEqual(r.ok, true); assert.strictEqual(callsTo(w, 'signer').length, 1, 'the retry did not ask the signer again'); assert.strictEqual(w.cmds.get(CMD).state, 'queued'); assert.strictEqual(w.actions.get('RA-0123456789').status, 'dispatched');
  assert.strictEqual(w.queued.envelope.cmd_id, CMD);
});

test('ingest refusing the command is reported with its reason and kept as push_failed', async () => {
  const w = world({ ingestReply: (m, p) => (m === 'POST' ? { status: 409, body: { detail: { error: 'no active responder identity serves that host', code: 'no_responder' } } } : null) });
  const r = await go(w); assert.strictEqual(r.code, 'queue_failed'); assert.ok(r.error.includes('no active responder')); assert.strictEqual(w.cmds.get(CMD).state, 'push_failed');
});

test('after the command expires an unqueued one cannot be retried, and the record says so', async () => {
  const w = world({ ingestThrows: true }); await go(w);
  w.ingestThrows = false; w.now += 400 * 1000;
  const r = await go(w); assert.deepStrictEqual([r.__status, r.code], [409, 'already_dispatched']); assert.strictEqual(callsTo(w, 'signer').length, 1);
  assert.strictEqual(await w.svc.reconcile(), 1); assert.strictEqual(w.cmds.get(CMD).state, 'expired'); assert.strictEqual(w.actions.get('RA-0123456789').status, 'failed');
  assert.ok(/expired/.test(w.actions.get('RA-0123456789').outcome_note));
});

test('an action is dispatched once: a second request after success is refused without asking anyone', async () => {
  const w = world(); await go(w); const before = w.calls.length;
  const r = await go(w); assert.deepStrictEqual([r.__status, r.code], [409, 'already_dispatched']); assert.strictEqual(w.calls.length, before);
});

// ------------------------------------------------------------------ what came back
async function dispatched(over) { const w = world(over); await go(w); return w; }

test('the responder\'s report updates the command record and the action', async () => {
  const w = await dispatched(); w.now += 5000;
  w.ingestStates.set(CMD, { state: 'delivered', reason: '', detail: '' }); assert.strictEqual(await w.svc.reconcile(), 1);
  assert.strictEqual(w.cmds.get(CMD).state, 'delivered'); assert.strictEqual(w.actions.get('RA-0123456789').status, 'dispatched');
  assert.strictEqual(await w.svc.reconcile(), 0, 'nothing changed, nothing written');
  w.ingestStates.set(CMD, { state: 'completed', reason: '', detail: '7 sections' }); await w.svc.reconcile();
  const a = w.actions.get('RA-0123456789'); assert.strictEqual(a.status, 'completed'); assert.strictEqual(a.completed_by, 'responder'); assert.ok(a.outcome_note.includes('7 sections') && a.outcome_note.includes('a-host1'));
  assert.strictEqual(await w.svc.reconcile(), 0, 'a finished command is not looked at again');
});

test('a host that refuses the command ends the action as failed, with the host\'s reason and nothing run', async () => {
  const w = await dispatched(); w.ingestStates.set(CMD, { state: 'rejected', reason: 'action_disabled', detail: 'triage is not enabled here' }); await w.svc.reconcile();
  const a = w.actions.get('RA-0123456789'); assert.strictEqual(a.status, 'failed'); assert.ok(a.outcome_note.includes('action_disabled') && a.outcome_note.includes('Nothing was run'));
  assert.strictEqual(w.cmds.get(CMD).reason, 'action_disabled');
});

test('failed, expired and silent commands all end the action as failed with a plain explanation', async () => {
  for (const [state, text] of [['failed', 'started the command and it failed'], ['expired', 'expired before the host fetched it'], ['no_result', 'no result came back']]) {
    const w = await dispatched(); w.ingestStates.set(CMD, { state, reason: '', detail: '' }); await w.svc.reconcile();
    assert.strictEqual(w.actions.get('RA-0123456789').status, 'failed', state); assert.ok(w.actions.get('RA-0123456789').outcome_note.includes(text), state);
  }
});

test('a command ingest no longer knows is "no result" only after it has expired', async () => {
  const w = await dispatched(); await w.svc.reconcile(); assert.strictEqual(w.cmds.get(CMD).state, 'queued', 'unknown but still live: wait');
  w.now += 400 * 1000; await w.svc.reconcile(); assert.strictEqual(w.cmds.get(CMD).state, 'no_result'); assert.strictEqual(w.actions.get('RA-0123456789').status, 'failed');
});

test('an unreachable or failing ingest changes nothing and does not throw', async () => {
  const w = await dispatched(); w.now += 400 * 1000; w.ingestThrows = true;
  assert.strictEqual(await w.svc.reconcile(), 0); assert.strictEqual(w.cmds.get(CMD).state, 'queued');
  w.ingestThrows = false; w.ingestReply = () => ({ status: 500, body: {} }); assert.strictEqual(await w.svc.reconcile(), 0);
});

test('the command route refreshes first, never returns the signed command, and 404s an unknown action', async () => {
  const w = await dispatched(); w.ingestStates.set(CMD, { state: 'completed', reason: '', detail: 'done' });
  const r = await w.svc.command(REQ, 'RA-0123456789');
  assert.strictEqual(r.command.state, 'completed'); assert.strictEqual(r.action_status, 'completed'); assert.ok(!('wire' in r.command) && !JSON.stringify(r).includes('AAAA'));
  assert.strictEqual((await w.svc.command(REQ, 'RA-FFFFFFFFFF')).__status, 404);
  const none = world(); assert.deepStrictEqual(await none.svc.command(REQ, 'RA-0123456789'), { command: null, action_status: 'approved' });
});

test('a failed refresh does not break the command route: the stored state is still shown', async () => {
  const w = await dispatched(); const orig = w.deps.ch.query;
  w.deps.ch.query = async (sql, p) => { if (/state IN/.test(sql)) throw new Error('boom'); return orig(sql, p); };
  const r = await w.svc.command(REQ, 'RA-0123456789'); assert.strictEqual(r.command.state, 'queued'); assert.strictEqual(r.action_status, 'dispatched');
});

// ------------------------------------------------------------------ the responder identity and the channel
test('a responder token needs the typed host id, an existing HOST, and is single-use for that host', async () => {
  let w = world(); assert.strictEqual((await w.svc.enrollToken(REQ, { asset_id: 'a-host1', confirm: 'nope' })).code, 'bad_confirm');
  assert.strictEqual((await w.svc.enrollToken(REQ, {})).code, 'bad_confirm'); assert.strictEqual((await w.svc.enrollToken(REQ, { asset_id: 'a-gone', confirm: 'a-gone' })).__status, 404);
  assert.strictEqual((await w.svc.enrollToken(REQ, { asset_id: 'a-k8s', confirm: 'a-k8s' })).code, 'not_a_host');
  for (const h of [0, 25, 1.5, 'x']) assert.strictEqual((await w.svc.enrollToken(REQ, { asset_id: 'a-host1', confirm: 'a-host1', ttl_hours: h })).code, 'bad_request');
  assert.strictEqual(callsTo(w, 'ingest').length, 0, 'nothing was asked of ingest for any of those');
  const r = await w.svc.enrollToken(REQ, { asset_id: 'a-host1', confirm: 'a-host1', ttl_hours: 2 });
  assert.strictEqual(r.token, 'enr_SECRETTOKEN');
  const [, , p, body] = callsTo(w, 'ingest')[0]; assert.strictEqual(p, '/v1/admin/tokens'); assert.deepStrictEqual([body.kind, body.scope, body.max_uses, body.ttl_hours], ['responder', 'a-host1', 1, 2]); assert.ok(body.label.includes('carol'));
  assert.ok(w.audit.every((a) => !JSON.stringify(a).includes('SECRETTOKEN')), 'the token is never audited');
  w = world({ ingestReply: () => ({ status: 500, body: {} }) }); assert.strictEqual((await w.svc.enrollToken(REQ, { asset_id: 'a-host1', confirm: 'a-host1' })).code, 'ingest_unavailable');
});

test('the responder list shows who is online and hides nothing about revoked ones', async () => {
  const w = world({ responders: [{ agent_id: 'ag-1', asset_id: 'a-host1', hostname: 'web-1', created: sec(T0) - 999, last_seen: sec(T0) - 10, revoked: 0, version: '0.1' }, { agent_id: 'ag-2', asset_id: 'a-host2', hostname: 'x', created: 1, last_seen: sec(T0) - 5000, revoked: 0 },
    { agent_id: 'ag-3', asset_id: 'a-host3', hostname: 'y', created: 1, last_seen: sec(T0) - 1, revoked: 1 }] });
  const r = await w.svc.responders(); assert.deepStrictEqual(r.responders.map((x) => [x.agent_id, x.online, x.revoked]), [['ag-1', true, false], ['ag-2', false, false], ['ag-3', false, true]]);
  assert.strictEqual((await world({ ingestReply: () => ({ status: 500, body: {} }) }).svc.responders()).code, 'ingest_unavailable');
});

test('the channel status says what is on and what is reachable, and survives everything being down', async () => {
  const w = world({ responders: [{ agent_id: 'ag-1', revoked: 0 }, { agent_id: 'ag-2', revoked: 1 }], signerReply: () => ({ status: 200, body: { ok: true, dispatch_enabled: true } }) });
  const c = await w.svc.channel(); assert.strictEqual(c.dispatch_enabled, true); assert.strictEqual(c.signer.reachable, true); assert.strictEqual(c.responders, 1);
  const down = world({ enabled: false, signerThrows: true, ingestThrows: true }); const d = await down.svc.channel();
  assert.deepStrictEqual([d.dispatch_enabled, d.signer.reachable, d.responders], [false, false, null]);
});

// ------------------------------------------------------------------ what the host sent back
const chunk = (section, n, of, rows, over = {}) => ({ event_id: `resp-${CMD}-${section}-${n}`, data: JSON.stringify({ cmd_id: CMD, action_id: 'RA-0123456789', action: 'collect_triage', section, chunk: n, chunks: of, rows, total_rows: rows.length, ...over }) });

test('chunks of a section are put back in order, sections in a fixed order, and each says whether it is complete', () => {
  const r = R.assembleResults([chunk('tmp', 1, 1, [{ name: 'x' }]), chunk('processes', 2, 3, [{ pid: 3 }]), chunk('processes', 1, 3, [{ pid: 1 }, { pid: 2 }]), chunk('accounts', 1, 1, [{ name: 'root' }])]);
  assert.deepStrictEqual(r.sections.map((s) => s.section), ['processes', 'accounts', 'tmp']);
  const p = r.sections[0]; assert.deepStrictEqual(p.rows.map((x) => x.pid), [1, 2, 3]); assert.deepStrictEqual([p.chunks, p.received, p.complete, p.row_count], [3, 2, false, 3], 'chunk 3 never arrived: said so');
  assert.strictEqual(r.sections[1].complete, true);
});

test('truncation and dropped rows are carried through, notes are kept once, unreadable parts are counted not trusted', () => {
  const r = R.assembleResults([chunk('sockets', 1, 2, [{ a: 1 }], { truncated: true, note: 'TIME_WAIT sockets were not listed', total_rows: 900 }), chunk('sockets', 2, 2, [{ a: 2 }], { dropped_rows: 4, note: 'second note' }), { event_id: 'x', data: '{not json' }, { event_id: 'y', data: JSON.stringify({ section: 'shadow', rows: [], chunk: 1, chunks: 1 }) },
    { event_id: 'z', data: JSON.stringify({ section: 'tmp', rows: 'no', chunk: 1, chunks: 1 }) }, { event_id: 'w', data: JSON.stringify({ section: 'tmp', rows: [], chunk: '1', chunks: 1 }) }]);
  const s = r.sections[0]; assert.deepStrictEqual([s.truncated, s.dropped_rows, s.note, s.total_rows, s.complete], [true, 4, 'TIME_WAIT sockets were not listed', 900, true]);
  assert.strictEqual(r.unreadable, 4); assert.strictEqual(r.sections.length, 1);
  assert.deepStrictEqual(R.assembleResults([]), { sections: [], unreadable: 0 });
});

test('the results route returns the command and its sections, binds the command id, bounds the read and audits the view', async () => {
  const w = await dispatched(); w.events = [chunk('processes', 1, 1, [{ pid: 1, name: 'init' }]), chunk('tmp', 1, 1, [])];
  const r = await w.svc.results(REQ, 'RA-0123456789');
  assert.strictEqual(r.command.cmd_id, CMD); assert.deepStrictEqual(r.results.map((s) => s.section), ['processes', 'tmp']); assert.strictEqual(r.partial, false); assert.deepStrictEqual(r.notes, []);
  const q = w.eventQueries[0]; assert.strictEqual(q.p.a, 'a-host1'); assert.strictEqual(q.p.c, CMD); assert.ok(/family = 'response\.result'/.test(q.sql) && /LIMIT 2001$/.test(q.sql) && /siem\.events\.ts >=/.test(q.sql), 'bound by host, command, time window and a hard limit');
  assert.ok(!/CMD|ab{8}/.test(q.sql.replace(/\{c:String\}/, '')), 'the command id is a parameter, never in the text');
  assert.ok(/AND JSONExtractString\(data, 'cmd_id'\) = \{c:String\}/.test(q.sql) && /asset_id = \{a:String\}/.test(q.sql), 'the condition that ties the rows to THIS command and host is in the query itself, not only in the parameters');
  const a = w.audit.find((x) => x.action === 'response.results.view'); assert.ok(a && a.detail.includes(CMD) && !a.detail.includes('init'), 'the view is audited without the data');
});

test('results say what is missing, what could not be read and when the read was capped', async () => {
  const w = await dispatched(); w.events = [chunk('processes', 1, 2, [{ pid: 1 }]), { event_id: 'bad', data: 'x' }];
  Object.defineProperty(w.events[1], 'data', { value: JSON.stringify({ cmd_id: CMD }) });          // matches the command but is not a result part
  const r = await w.svc.results(REQ, 'RA-0123456789'); assert.strictEqual(r.results[0].complete, false); assert.ok(r.notes.some((n) => /not arrived/.test(n)) && r.notes.some((n) => /could not be read/.test(n)));
  const big = await dispatched(); big.events = Array.from({ length: 2001 }, (_, i) => chunk('tmp', i + 1, 5000, []));
  const c = await big.svc.results(REQ, 'RA-0123456789'); assert.strictEqual(c.partial, true); assert.ok(c.notes.some((n) => /More stored parts/.test(n)));
});

test('results exist only for a dispatched triage; another action or no command gives a clear answer', async () => {
  const w = world(); assert.deepStrictEqual(Object.keys(await w.svc.results(REQ, 'RA-0123456789')).sort(), ['command', 'note', 'results']);
  assert.strictEqual(w.eventQueries, undefined, 'no command: ClickHouse is not asked for events');
  w.actions.get('RA-0123456789').action = 'kill_process'; assert.deepStrictEqual([(await w.svc.results(REQ, 'RA-0123456789')).__status], [409]);
  assert.strictEqual((await w.svc.results(REQ, 'RA-FFFFFFFFFF')).__status, 404);
});

test('the results route needs investigate: triage shows accounts, processes and key fingerprints', () => {
  const routes = {}; const mk = (perm, fn) => [Object.assign(fn, { perm })];
  require(path.join(SRC, 'routes', 'response'))({ get: (p, f) => { routes['GET ' + p] = f; }, post: () => {} }, mk);
  assert.strictEqual(routes['GET /response/actions/:id/results'].perm, 'investigate');
  assert.strictEqual(auth.can('viewer', 'investigate'), false); assert.strictEqual(auth.can('analyst', 'investigate'), true);
});

test('the actions list refreshes the ones that are with a host, so it never shows "sent" for something finished', async () => {
  const w = await dispatched(); w.ingestStates.set(CMD, { state: 'completed', reason: '', detail: '2 sections' });
  const stale = [{ ...w.actions.get('RA-0123456789'), status: 'dispatched' }, { action_id: 'RA-OTHER', status: 'approved' }];
  const rows = await w.svc.refresh(stale);
  assert.strictEqual(rows[0].status, 'completed'); assert.strictEqual(rows[1].status, 'approved'); assert.strictEqual(rows.length, 2, 'order and other rows are untouched');
  assert.strictEqual(callsTo(w, 'ingest').filter((c) => c[1] === 'GET').length, 1, 'only the dispatched action was looked at');
});

test('refreshing the list changes nothing and costs no ingest call when nothing is with a host', async () => {
  const w = world(); const list = [{ action_id: 'RA-0123456789', status: 'approved' }, { action_id: 'RA-X', status: 'completed' }];
  assert.strictEqual(await w.svc.refresh(list), list); assert.strictEqual(w.calls.length, 0); assert.deepStrictEqual(await w.svc.refresh([]), []); assert.strictEqual(await w.svc.refresh(null), null);
});

test('a failing ingest never fails the list and at most ten actions are refreshed per request', async () => {
  const w = await dispatched(); w.ingestThrows = true; const rows = [{ action_id: 'RA-0123456789', status: 'dispatched' }];
  assert.deepStrictEqual(await w.svc.refresh(rows), rows, 'returned as stored');
  w.ingestThrows = false; w.calls.length = 0;
  const many = Array.from({ length: 25 }, () => ({ action_id: 'RA-0123456789', status: 'dispatched' }));
  await w.svc.refresh(many); assert.ok(callsTo(w, 'ingest').length <= 10, String(callsTo(w, 'ingest').length));
});

test('the Response Actions list route refreshes in-flight commands before it answers', () => {
  const src = require('fs').readFileSync(path.join(SRC, 'routes', 'response.js'), 'utf8');
  assert.ok(/rows: await svc\.refresh\(rows\)/.test(src), 'a list that does not refresh shows "sent to the host" for finished work');
  assert.ok(src.indexOf('svc.refresh(rows)') > src.indexOf("FROM siem.response_actions FINAL WHERE ${conds.join(' AND ')}"), 'and only after the rows were read');
});
