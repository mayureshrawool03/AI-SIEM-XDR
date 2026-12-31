'use strict';
// Process tree (src/proctree.js, routes/processes.js, docs/process-tree.md): links inferred from pid, ppid and time. Rows are hand-built; no database.
const test = require('node:test');
const assert = require('node:assert');
const path = require('path');
const SRC = path.join(__dirname, '..', 'src');
const P = require(path.join(SRC, 'proctree'));

let n = 0;
const T0 = Date.parse('2026-01-15T10:00:00Z');
const at = (s) => new Date(T0 + s * 1000).toISOString().replace('T', ' ').replace('Z', '');
const start = (pid, ppid, s, name = 'p' + pid, extra = {}) => ({ event_id: 'e' + (++n), ts: at(s), action: 'start', pid, ppid, name, exe: '/bin/' + name, cmdline: name, user: 'alice', uid: 1000, auid: 1000, login_user: 'alice', severity: 0, rule_id: '', source: 'auditd', ...extra });
const end = (pid, s, code = 0) => ({ event_id: 'x' + (++n), ts: at(s), action: 'end', pid, ppid: 1, exit_code: code });
const pool = (rows) => { const list = P.instances(rows.filter((r) => r.action === 'start')); const ends = P.endsByPid(rows.filter((r) => r.action === 'end')); P.markEnds(list, ends); return { list, ends }; };
const find = (pl, name) => pl.list.find((x) => x.name === name);

test('a chain sshd > bash > curl is followed up and down by pid and time', () => {
  const pl = pool([start(100, 1, 0, 'sshd'), start(200, 100, 10, 'bash'), start(300, 200, 20, 'curl'), start(301, 200, 25, 'wget')]);
  const up = P.ancestors(find(pl, 'curl'), pl);
  assert.deepStrictEqual(up.chain.map((a) => a.node.name), ['bash', 'sshd']);
  assert.ok(up.chain.every((a) => a.link.confidence === 'matched'));
  assert.deepStrictEqual([up.stop.confidence, up.stop.ppid], ['unseen', 1], 'init was never seen');
  const d = P.descendants(find(pl, 'sshd'), pl);
  assert.deepStrictEqual(d.tree.map((c) => c.node.name), ['bash']); assert.deepStrictEqual(d.tree[0].children.map((c) => c.node.name), ['curl', 'wget']); assert.strictEqual(d.count, 3);
});

test('a parent that was never seen produces no link, and says why', () => {
  const pl = pool([start(300, 999, 20, 'curl')]);
  const r = P.resolveParent(find(pl, 'curl'), P.byPid(pl.list), pl.ends);
  assert.deepStrictEqual([r.parent, r.confidence], [null, 'unseen']);
  assert.strictEqual(P.resolveParent({ ppid: 0, ms: 1 }, new Map(), new Map()).confidence, 'unseen');
});

test('a child is never linked to a process that started AFTER it', () => {
  const pl = pool([start(300, 200, 20, 'curl'), start(200, 1, 30, 'bash')]);
  assert.strictEqual(P.resolveParent(find(pl, 'curl'), P.byPid(pl.list), pl.ends).confidence, 'unseen');
});

test('a reused pid: the newest earlier start is the parent and the link is called ambiguous', () => {
  const pl = pool([start(200, 1, 0, 'old-bash'), start(200, 50, 100, 'new-bash'), start(300, 200, 110, 'curl')]);
  const r = P.resolveParent(find(pl, 'curl'), P.byPid(pl.list), pl.ends);
  assert.strictEqual(r.parent.name, 'new-bash'); assert.strictEqual(r.confidence, 'ambiguous'); assert.strictEqual(r.candidates, 2);
});

test('children go to the process that owned the pid at that moment, not to every process with that pid', () => {
  const pl = pool([start(200, 1, 0, 'old-bash'), start(300, 200, 10, 'child-of-old'), start(200, 50, 100, 'new-bash'), start(301, 200, 110, 'child-of-new')]);
  const d1 = P.descendants(find(pl, 'old-bash'), pl), d2 = P.descendants(find(pl, 'new-bash'), pl);
  assert.deepStrictEqual(d1.tree.map((c) => c.node.name), ['child-of-old']); assert.deepStrictEqual(d2.tree.map((c) => c.node.name), ['child-of-new']);
});

test('an exit recorded before the child started is a conflict: the parent is not used', () => {
  const pl = pool([start(200, 1, 0, 'bash'), end(200, 30), start(300, 200, 60, 'curl')]);
  const r = P.resolveParent(find(pl, 'curl'), P.byPid(pl.list), pl.ends);
  assert.strictEqual(r.parent, null); assert.strictEqual(r.confidence, 'conflict'); assert.ok(r.exited_before);
  assert.strictEqual(find(pl, 'bash').end_ts, at(30), 'the exit is shown on the process');
});

test('an exit AFTER the child started is fine, and exit codes are carried', () => {
  const pl = pool([start(200, 1, 0, 'bash'), start(300, 200, 10, 'curl'), end(200, 30, 3)]);
  assert.strictEqual(P.resolveParent(find(pl, 'curl'), P.byPid(pl.list), pl.ends).confidence, 'matched');
  assert.strictEqual(find(pl, 'bash').exit_code, 3);
});

test('a re-exec of the same pid under the same parent is one process with two images', () => {
  const pl = pool([start(200, 1, 0, 'sh'), start(200, 1, 1, 'curl'), start(400, 200, 2, 'child')]);
  assert.strictEqual(pl.list.filter((x) => x.pid === 200).length, 1);
  const p = pl.list.find((x) => x.pid === 200); assert.strictEqual(p.name, 'curl'); assert.deepStrictEqual(p.images.map((i) => i.name), ['sh', 'curl']);
  assert.strictEqual(P.nodeView(p).images.length, 2);
  assert.deepStrictEqual(P.descendants(p, pl).tree.map((c) => c.node.name), ['child']);
  const apart = pool([start(200, 1, 0, 'a'), start(200, 1, 60, 'b')]);
  assert.strictEqual(apart.list.length, 2, 'a minute apart is a new process (the pid was reused)');
  assert.strictEqual(pool([start(200, 1, 0, 'a'), start(200, 2, 1, 'b')]).list.length, 2, 'a different parent is a different process');
});

test('duplicate deliveries of one event do not create a second process', () => {
  const r = start(200, 1, 0, 'sh');
  assert.strictEqual(pool([r, { ...r }, { ...r }]).list.length, 1);
});

test('loops in bad data cannot hang the walk', () => {
  const pl = pool([start(1, 2, 0, 'a'), start(2, 1, 1, 'b'), start(1, 2, 60, 'c')]);
  const up = P.ancestors(find(pl, 'c'), pl);
  assert.ok(up.chain.length <= P.MAX_UP);
  const d = P.descendants(find(pl, 'a'), pl); assert.ok(d.count <= 3);
});

test('two processes that each claim the other as parent at the same instant do not loop', () => {
  const pl = pool([start(1, 2, 0, 'a'), start(2, 1, 0, 'b')]);
  const up = P.ancestors(find(pl, 'a'), pl);
  assert.ok(up.chain.length <= 2, 'the walk stopped at the loop, not at the limit'); assert.strictEqual(up.stop.confidence, 'conflict'); assert.match(up.stop.note, /loop/);
});

test('an exit from an earlier use of the pid is not given to the process that reused it', () => {
  const pl = pool([start(200, 1, 0, 'old'), end(200, 10, 7), start(200, 50, 100, 'new')]);
  assert.strictEqual(find(pl, 'old').end_ts, at(10)); assert.strictEqual(find(pl, 'old').exit_code, 7);
  assert.strictEqual(find(pl, 'new').end_ts, null, 'it has not exited as far as the data shows');
});

test('depth and size limits are enforced and reported', () => {
  const rows = [start(1, 0, 0, 'root')]; for (let i = 2; i <= 40; i++) rows.push(start(i, i - 1, i));
  const pl = pool(rows); const d = P.descendants(find(pl, 'root'), pl);
  assert.strictEqual(d.truncated, true); let depth = 0, cur = d.tree; while (cur.length) { depth++; cur = cur[0].children; } assert.strictEqual(depth, P.MAX_DEPTH);
  const wide = [start(1, 0, 0, 'root')]; for (let i = 0; i < 400; i++) wide.push(start(1000 + i, 1, 1 + i / 100, 'w' + i));
  const wp = pool(wide); const dw = P.descendants(find(wp, 'root'), wp); assert.strictEqual(dw.count, P.MAX_NODES); assert.strictEqual(dw.truncated, true);
  const long = [start(1, 0, 0, 'p1')]; for (let i = 2; i <= 40; i++) long.push(start(i, i - 1, i));
  const up = P.ancestors(find(pool(long), 'p40') || pool(long).list[pool(long).list.length - 1], pool(long));
  assert.strictEqual(up.chain.length, P.MAX_UP); assert.strictEqual(up.stop.confidence, 'truncated');
});

test('connections belong to the process that owned the pid when they happened', () => {
  const pl = pool([start(200, 1, 0, 'old'), start(200, 50, 100, 'new')]);
  const c = (s, ip, pid = 200) => ({ ts: at(s), pid, direction: 'outbound', proto: '', dst_ip: ip, dst_port: 443 });
  const per = P.attachConnections(pl.list, [c(10, '198.51.100.1'), c(150, '198.51.100.2'), c(160, '198.51.100.3'), c(5, '203.0.113.9', 999), c(-5, '203.0.113.8')]);
  assert.deepStrictEqual(per.get(find(pl, 'old').id).rows.map((x) => x.dst_ip), ['198.51.100.1']);
  assert.deepStrictEqual(per.get(find(pl, 'new').id).rows.map((x) => x.dst_ip), ['198.51.100.2', '198.51.100.3']);
  assert.strictEqual(per.size, 2, 'a connection before the first start, or of an unknown pid, belongs to nobody');
  const many = P.attachConnections(pl.list, Array.from({ length: 100 }, (_, i) => c(10 + i / 100, '198.51.100.7'))).get(find(pl, 'old').id);
  assert.strictEqual(many.total, 100); assert.strictEqual(many.rows.length, P.CONN_PER_NODE, 'the total is kept, the list is capped');
});

test('unset uid values are not shown as numbers, and the view carries what an analyst needs', () => {
  const pl = pool([start(5, 1, 0, 'x', { uid: 4294967295, auid: 4294967295, login_user: '' })]);
  assert.strictEqual(pl.list[0].uid, null); assert.strictEqual(pl.list[0].auid, null);
  const v = P.nodeView(pl.list[0]); for (const k of ['id', 'pid', 'ppid', 'ts', 'name', 'exe', 'cmdline', 'user', 'severity', 'end_ts']) assert.ok(k in v, k);
});

// ------------------------------------------------------------------ the route (database faked)
const ch = require(path.join(SRC, 'ch'));
const store = { procs: [], conns: [], fail: null, sqls: [] };
ch.query = async (sql, p = {}) => {
  store.sqls.push(sql); if (store.fail) throw new Error(store.fail);
  if (sql.includes('FROM siem.network_events')) return store.conns;
  if (sql.includes('uniqExact')) return [{ n: store.procs.length }];
  if (sql.includes('event_id = {id:String}')) return store.procs.filter((r) => r.event_id === p.id && r.asset_id === p.asset);
  const pidsIn = (sql.match(/pid IN \(([\d,]+)\)/) || [])[1]; const set = new Set((pidsIn || '').split(',').map(Number));
  const ppidToo = sql.includes('OR ppid IN'); if (!p.from) return store.procs; const from = Date.parse(p.from.replace(' ', 'T') + 'Z'), to = Date.parse(p.to.replace(' ', 'T') + 'Z');
  if (pidsIn) return store.procs.filter((r) => r.asset_id === p.asset && (set.has(r.pid) || (ppidToo && set.has(r.ppid))) && Date.parse(r.ts.replace(' ', 'T') + 'Z') >= from && Date.parse(r.ts.replace(' ', 'T') + 'Z') <= to);
  return store.procs;
};
const routes = {}; const mk = (perm, fn) => [Object.assign(fn, { perm })];
require(path.join(SRC, 'routes', 'processes'))({ get: (p, f) => { routes['GET ' + p] = f; } }, mk);
const call = (route, query = {}) => routes[route]({ query, user: { name: 'alice', role: 'analyst' } }, {});
const reset = () => { store.procs = []; store.conns = []; store.fail = null; store.sqls.length = 0; };
const rec = (r) => ({ asset_id: 'h1', hostname: 'web-01', exit_code: -1, cwd: '', tty: '', session: '', ...r });

test('the routes are read-only and need only the read permission', () => {
  assert.strictEqual(routes['GET /processes'].perm, 'read'); assert.strictEqual(routes['GET /process/tree'].perm, 'read');
});

test('the tree route returns ancestors, descendants, connections, link confidence and honest notes', async () => {
  reset(); n = 0;
  store.procs = [rec(start(100, 1, 0, 'sshd')), rec(start(200, 100, 10, 'bash')), rec(start(300, 200, 20, 'curl')), rec(start(301, 300, 21, 'sh')), rec(start(999, 1, 22, 'unrelated'))];
  store.conns = [{ ts: at(22), pid: 300, direction: 'outbound', proto: '', src_ip: '', src_port: 0, dst_ip: '198.51.100.4', dst_port: 80 }];
  const focus = store.procs[2];
  const r = await call('GET /process/tree', { asset: 'h1', id: focus.event_id });
  assert.strictEqual(r.focus.name, 'curl'); assert.strictEqual(r.hostname, 'web-01');
  assert.deepStrictEqual(r.ancestors.map((a) => a.name), ['sshd', 'bash'], 'root first');
  assert.deepStrictEqual(r.tree.map((c) => c.name), ['sh']); assert.strictEqual(r.focus.connections.total, 1); assert.strictEqual(r.focus.connections.rows[0].dst_ip, '198.51.100.4'); assert.strictEqual(r.focus.connections.rows[0].proto, '');
  assert.strictEqual(r.ancestors[1].link.confidence, 'matched'); assert.strictEqual(r.ancestors_stop.confidence, 'unseen');
  assert.ok(r.notes.some((t) => /No process exits are recorded/.test(t)), 'without exit events the limit is stated'); assert.ok(/not a proof/.test(r.method));
  assert.ok(!JSON.stringify(r).includes('unrelated'), 'other processes of the host are not included');
});

test('every query is bound to the host and uses only integers from the database in IN lists', async () => {
  reset(); n = 0; store.procs = [rec(start(100, 1, 0, 'a')), rec(start(200, 100, 5, 'b'))];
  await call('GET /process/tree', { asset: 'h1', id: store.procs[1].event_id });
  for (const q of store.sqls) { assert.ok(/asset_id = \{asset:String\}/.test(q)); assert.ok(!/'h1'/.test(q), 'the host is a bound parameter, never text in the SQL'); assert.ok(!/\bts\s*>=/.test(q.replace(/siem\.\w+\.ts/g, '')), 'time columns are qualified'); }
});

test('bad input is refused and a missing process is a 404', async () => {
  reset();
  assert.strictEqual((await call('GET /process/tree', { asset: 'h1' })).__status, 400); assert.strictEqual((await call('GET /process/tree', { id: 'x' })).__status, 400);
  assert.strictEqual((await call('GET /process/tree', { asset: 'h1', id: 'nope' })).__status, 404);
});

test('a missing table is reported as a migration to apply; other failures are not hidden', async () => {
  reset(); store.fail = 'clickhouse: Table siem.process_events does not exist (UNKNOWN_TABLE)';
  const r = await call('GET /process/tree', { asset: 'h1', id: 'x' }); assert.strictEqual(r.__status, 503); assert.strictEqual(r.code, 'migration_required');
  assert.strictEqual((await call('GET /processes', {})).__status, 503);
  store.fail = 'clickhouse: Timeout (TIMEOUT_EXCEEDED)'; await assert.rejects(() => call('GET /processes', {}), /Timeout/);
});

test('a failing connection query leaves the tree intact and says connections are unavailable', async () => {
  reset(); n = 0; store.procs = [rec(start(100, 1, 0, 'a'))];
  const real = ch.query; ch.query = async (sql, p) => { if (sql.includes('FROM siem.network_events')) throw new Error('clickhouse: boom (CANNOT_PARSE)'); return real(sql, p); };
  try { const r = await call('GET /process/tree', { asset: 'h1', id: store.procs[0].event_id }); assert.strictEqual(r.focus.name, 'a'); assert.match(r.connections_note, /could not be read/); } finally { ch.query = real; }
});

test('the list route clamps paging, binds the filters and only lists starts', async () => {
  reset(); store.procs = [rec(start(1, 0, 0, 'a'))];
  const r = await call('GET /processes', { limit: '99999', offset: '-4', q: "x'; DROP TABLE y;--", asset: 'h1', user: 'alice', severity: 'flagged' });
  assert.strictEqual(r.limit, 200); assert.strictEqual(r.offset, 0);
  const q = store.sqls[0]; assert.ok(/action = 'start'/.test(q) && /LIMIT 200 OFFSET 0/.test(q) && !/DROP TABLE/.test(q) && /severity > 0/.test(q));
});
