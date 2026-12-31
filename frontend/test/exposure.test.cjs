'use strict';
// Exposure view logic (public/exposure.js, bounded.js): filters, sorting, graph limits, direct vs indirect, sources/partial states, bounded requests that always end.
const test = require('node:test'); const assert = require('node:assert'); const fs = require('node:fs'); const path = require('node:path');
const load = (f) => import(path.join(__dirname, '../public', f));
const item = (o) => ({ id: 'pe:x', kind: 'peer_host', entity: { id: 'h:b', label: 'db-01', ip: '10.0.0.12' }, relation: 'outbound', relation_text: 'Outbound connection', basis: 'observed', direction: 'outbound', direction_basis: 'derived: the local port is not a listener', proto: 'tcp', port: 22, service: 'SSH', processes: ['ssh'], sources: ['Connection snapshots'], first: '2026-11-30T06:00:00Z', last: '2026-11-30T11:50:00Z', freshness: { state: 'current', text: '10 min ago' }, count: 5, connections: 2, confidence: { level: 'high', text: 't' }, identity: { basis: 'inferred', text: 'x' }, why: [], limitations: [], priority: 1, links: {}, ...o });
const data = (items, o = {}) => ({ host: { asset_id: 'a-web', hostname: 'web-01' }, items, ...o });

test('filters keep only known values and round-trip to address parameters', async () => {
  const X = await load('exposure.js'); const c = X.filtersOf({ xh: 'a-web', xm: 'evidence', xr: '99y', xk: 'bogus', xd: 'inbound', xs: 'nope', xl: '9999', xq: 'x'.repeat(200) });
  assert.deepStrictEqual([c.host, c.mode, c.range, c.kind, c.direction, c.sort, c.limit, c.q.length], ['a-web', 'evidence', '7d', '', 'inbound', 'priority', 200, 80]); assert.strictEqual(X.filtersOf({ xh: '../x' }).host, '');
  const p = X.paramsOf(c); assert.deepStrictEqual(X.filtersOf(p).direction, 'inbound'); assert.ok(!('xr' in p));
});
test('rows are filtered and sorted deterministically; the table and the graph use the same items', async () => {
  const X = await load('exposure.js'); const a = item({ id: 'a', entity: { id: 'h:a', label: 'app', ip: '1' }, last: '2026-11-30T09:00:00Z', direction: 'inbound' }); const b = item({ id: 'b' }); const l = item({ id: 'l', kind: 'listener', direction: 'none', freshness: { state: 'old' }, port: 8080, entity: { id: 'l:8080', label: '8080/tcp' } });
  const c = X.filtersOf({}); assert.strictEqual(X.rowsOf([a, b, l], { ...c, kind: 'listener' }).length, 1); assert.strictEqual(X.rowsOf([a, b, l], { ...c, direction: 'inbound' })[0].id, 'a'); assert.strictEqual(X.rowsOf([a, b, l], { ...c, fresh: 'old' })[0].id, 'l'); assert.strictEqual(X.rowsOf([a, b, l], { ...c, q: '8080' }).length, 1);
  assert.deepStrictEqual(X.sortRows([b, a], 'last', false).map((i) => i.id), ['a', 'b']); assert.deepStrictEqual(X.sortRows([a, b, l], 'freshness', false).map((i) => i.id), ['a', 'b', 'l']);
});
test('graph limits: at most `limit` entities drawn, the rest counted, never silently dropped; duplicates of one entity merge', async () => {
  const X = await load('exposure.js'); const items = Array.from({ length: 60 }, (_, i) => item({ id: 'p' + i, entity: { id: 'h:' + i, label: 'n' + i } })); items.push(item({ id: 'dup', entity: { id: 'h:0', label: 'n0' }, port: 3306 }));
  const g = X.graphOf(data(items), items, { limit: 40 }); assert.strictEqual(g.nodes.length, 41); assert.strictEqual(g.hidden.total, 20); assert.strictEqual(g.hidden.by.peer_host, 20); assert.ok(g.edges.some((e) => e.label.startsWith('3306')), 'a second flow to a drawn entity still draws');
  const e = g.edges[0]; assert.deepStrictEqual([e.from, e.to, e.fact, e.direction_inferred], ['h:a-web', 'h:0', 'observed', true]);
  const inb = X.graphOf(data([item({ direction: 'inbound', direction_basis: 'stated by the endpoint event record' })]), [item({ direction: 'inbound', direction_basis: 'stated by the endpoint event record' })], {}).edges[0]; assert.deepStrictEqual([inb.from, inb.to, inb.direction_inferred], ['h:b', 'h:a-web', false]);
});
test('second-hop nodes come only from the peer\'s own records, are marked indirect, never repeat the selected host, and are capped', async () => {
  const X = await load('exposure.js'); const peer = { items: [item({ id: 'x1', entity: { id: 'h:a-web', label: 'web-01' } }), item({ id: 'x2', entity: { id: 'h:c', label: 'cache' } }), item({ id: 'x3', kind: 'listener', entity: { id: 'l:1', label: '1' } }), ...Array.from({ length: 50 }, (_, i) => item({ id: 'y' + i, entity: { id: 'h:z' + i, label: 'z' + i } }))] };
  const hop = X.hopFrom('h:b', 'db-01', peer, 'h:a-web', 30); assert.strictEqual(hop.length, 30); assert.ok(hop.every((x) => x.via === 'h:b') && !hop.some((x) => x.node.id === 'h:a-web' || x.node.id === 'l:1')); assert.match(hop[0].node.type_label, /indirect/);
  const base = [item({ entity: { id: 'h:b', label: 'db-01' } })]; const g = X.graphOf(data(base), base, { hop }); assert.ok(g.nodes.filter((n) => n.indirect).length === 30 && g.edges.filter((e) => e.indirect).length === 30);
  assert.strictEqual(X.graphOf(data(base), base, { hop: [{ ...hop[0], via: 'h:nowhere' }] }).nodes.filter((n) => n.indirect).length, 0, 'an expansion whose peer is not drawn is not drawn');
});
test('sources: failures sort first and the notice says a failed source is not "nothing found"; no notice when all read', async () => {
  const X = await load('exposure.js'); const src = [{ key: 'a', label: 'A', state: 'ok' }, { key: 'b', label: 'B', state: 'failed', error: 'timed out after 9 s' }, { key: 'c', label: 'C', state: 'not_collected' }, { key: 'd', label: 'D', state: 'wat' }];
  assert.deepStrictEqual(X.sourceStrip(src).map((s) => s.key), ['b', 'd', 'a', 'c']); assert.match(X.partialNotice({ sources: src }).text, /B \(timed out after 9 s\).*not "nothing found"/); assert.strictEqual(X.partialNotice({ sources: [src[0], src[2]] }), null); assert.strictEqual(X.sourceInfo('wat')[1], 'Failed');
});
test('wording: tiles never claim reach, and links are internal only', async () => {
  const X = await load('exposure.js'); const t = X.summaryTiles({ managed_hosts_total: 3, managed_hosts_outbound: 2, managed_hosts_inbound: 1, services_observed: 4, unmanaged_peers: 5, public_addresses: 2, listeners: { total: 3, loopback: 1, interface: 1, wildcard: 1, unknown_owner: 1 }, accounts: 2, indirect_hosts: 0 });
  const u = X.summaryTiles({ managed_hosts_total: 0, managed_hosts_outbound: 0, managed_hosts_inbound: 0, services_observed: 0, unmanaged_peers: 0, public_addresses: 0, listeners: { total: 3, loopback: 0, interface: 0, wildcard: 3, unknown_owner: 0 }, accounts: 0, indirect_hosts: 0 }, [{ key: 'connections', label: 'Connection snapshots', state: 'failed' }]);
  assert.deepStrictEqual(u.slice(0, 3).map((x) => x.value), ['—', '—', '—']); assert.match(u[0].sub, /not "none"/); assert.strictEqual(u[3].value, 3);
  assert.strictEqual(t.length, 6); assert.match(t[0].sub, /not "can reach"/); assert.ok(!t.some((x) => /internet/i.test(x.sub))); assert.strictEqual(X.safeHref('javascript:alert(1)'), ''); assert.strictEqual(X.safeHref('//evil.example'), ''); assert.ok(X.safeHref('#/assets?asset=a-1'));
});
test('bounded fetch: a request that never answers times out, a caller abort is "cancelled", success passes through, listeners are removed', async () => {
  const { boundedFetch, failureOf, navigationSignal } = await load('bounded.js'); const hang = (u, init) => new Promise((_, rej) => { const stop = () => rej(Object.assign(new Error('aborted'), { name: 'AbortError' })); if (init.signal.aborted) stop(); else init.signal.addEventListener('abort', stop); });
  await assert.rejects(boundedFetch(hang, '/x', {}, { timeoutMs: 30 }), (e) => e.kind === 'timeout' && /did not answer within/.test(e.message));
  const ctl = new AbortController(); const p = boundedFetch(hang, '/x', {}, { timeoutMs: 5000, signal: ctl.signal }); ctl.abort(); await assert.rejects(p, (e) => e.kind === 'cancelled');
  const done = new AbortController(); done.abort(); await assert.rejects(boundedFetch(hang, '/x', {}, { timeoutMs: 5000, signal: done.signal }), (e) => e.kind === 'cancelled');
  assert.strictEqual((await boundedFetch(async () => ({ ok: true }), '/x', {}, { timeoutMs: 50 })).ok, true);
  const fake = { l: [], addEventListener(n, f) { this.l.push(f); }, removeEventListener() { this.l = []; } }; const s = navigationSignal(fake); assert.strictEqual(s.aborted, false); fake.l[0](); assert.strictEqual(s.aborted, true);
  assert.deepStrictEqual([failureOf({ kind: 'timeout', message: 'm' }).retry, failureOf({ status: 403 }).retry, failureOf({ status: 502, message: 'x' }).retry, failureOf({ status: 404 }).title], [true, false, true, 'Not found']);
});
test('loading always ends: the panel source has a timeout, a cancel button, an error with retry, and no unbounded api() call for exposure', () => {
  const src = fs.readFileSync(path.join(__dirname, '../public/exposurepanel.js'), 'utf8');
  assert.match(src, /apiBounded\(`\/exposure\/host/); assert.match(src, /timeoutMs: LOAD_MS/); assert.match(src, /'Cancel'/); assert.match(src, /'Try again'/); assert.ok(!/\bapi\(`\/exposure/.test(src)); assert.match(src, /navigationSignal\(\)/); assert.match(src, /clearInterval/);
  for (const f of ['blastpage.js', 'investigationpage.js']) assert.match(fs.readFileSync(path.join(__dirname, '../public', f), 'utf8'), /incidentExposure\(/, f);
  assert.match(src, /does not show that this host is compromised/); assert.match(src, /Evidence of compromise \(separate/);
});

test('column layout: every entity has its own row beside the host, deterministic, hops sit outside their peer, dragged nodes stay, edge labels thin out as it grows', async () => {
  const X = await load('exposure.js'); const types = ['host', 'address', 'service', 'account'];
  const nodes = [{ id: 'c', center: true, type: 'host', label: 'me' }, ...Array.from({ length: 30 }, (_, i) => ({ id: 'n' + i, type: types[i % 4], label: 'node-' + i }))];
  const a = X.columnLayout(nodes); assert.deepStrictEqual([...a.pos], [...X.columnLayout(nodes).pos]); assert.deepStrictEqual(a.pos.get('c'), { x: 0, y: 0 });
  const leaves = nodes.slice(1).map((n) => a.pos.get(n.id)); assert.deepStrictEqual([...new Set(leaves.map((p) => p.x))].sort((m, n) => m - n), [-300, 300]);
  for (const side of [-300, 300]) { const ys = leaves.filter((p) => p.x === side).map((p) => p.y).sort((m, n) => m - n); assert.ok(ys.every((y, i) => !i || y - ys[i - 1] >= 46)); }
  assert.ok(a.bounds.maxX >= 300 + X.LABEL_ROOM && a.bounds.minX <= -300 - X.LABEL_ROOM, 'the fitted area has room for the names');
  const withHop = X.columnLayout([...nodes, { id: 'z', indirect: true, type: 'address', label: 'z' }], { edges: [{ from: 'n3', to: 'z', indirect: true }] }); assert.strictEqual(withHop.pos.get('z').x, Math.sign(withHop.pos.get('n3').x) * 600);
  assert.deepStrictEqual(X.columnLayout(nodes, { pinned: new Map([['n3', { x: 5, y: 6 }]]) }).pos.get('n3'), { x: 5, y: 6 }); assert.strictEqual(X.columnLayout([]).pos.size, 0);
  assert.strictEqual(X.edgeLabelShown({ kind: 'listens' }, { edgeCount: 3, selected: false }), false); assert.strictEqual(X.edgeLabelShown({ kind: 'connection' }, { edgeCount: 30, selected: false }), false); assert.strictEqual(X.edgeLabelShown({ kind: 'connection' }, { edgeCount: 5, selected: false }), true); assert.strictEqual(X.edgeLabelShown({ kind: 'listens' }, { edgeCount: 30, selected: true }), true);
});
