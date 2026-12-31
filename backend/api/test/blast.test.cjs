'use strict';
// Blast Radius page API (routes/blast.js): entities named by more than one incident, authorization, audit, states. A stubbed database: no ClickHouse.
const test = require('node:test');
const assert = require('node:assert');
const ch = require('../src/ch');
const audit = require('../src/audit');
const auth = require('../src/auth');
const mod = require('../src/routes/blast');

function harness(rowsFor) {
  const routes = new Map(); const perms = new Map(); mod({ get: (p, perm, fn) => { routes.set('GET ' + p, fn); perms.set('GET ' + p, perm); } }, (perm, fn) => [perm, fn]);
  const real = ch.query; const calls = []; ch.query = async (sql, params) => { calls.push({ sql, params }); const v = rowsFor(sql, params); if (v instanceof Error) throw v; return v; };
  const logged = []; const realLog = audit.log; audit.log = (r, a, res, d) => logged.push([a, res, d]);
  return { routes, perms, calls, logged, restore: () => { ch.query = real; audit.log = realLog; } };
}
const req = (q = {}) => ({ user: { name: 'ann', role: 'analyst' }, query: q });
const row = (ent, lbl, ids) => ({ ent, lbl, inc_ids: ids, inc_n: ids.length });

test('the page API needs the read permission like every investigation view, and a viewer may read it but not act', () => {
  const hh = harness(() => []); try { assert.strictEqual(hh.perms.get('GET /blast/shared'), 'read'); assert.ok(auth.can('viewer', 'read')); assert.ok(!auth.can('viewer', 'respond')); } finally { hh.restore(); }
});
test('an entity named by records of two incidents is listed with both, as a fact about the records and nothing more', async () => {
  const hh = harness((sql) => (/m\.asset_id/.test(sql) ? [row('a1', 'web-01', ['i1', 'i2'])] : /m\.user/.test(sql) ? [row('root', 'root', ['i1', 'i2', 'i3'])] : /m\.src_ip/.test(sql) ? [row('203.0.113.5', '203.0.113.5', ['i1', 'i2'])] : []));
  try {
    const d = await hh.routes.get('GET /blast/shared')(req({ range: '30d' })); assert.strictEqual(d.range, '30d'); assert.strictEqual(hh.calls[0].params.d, 30); assert.strictEqual(hh.calls[0].params.min, 2);
    assert.deepStrictEqual(d.entities.map((e) => [e.type, e.value, e.incident_count]), [['account', 'root', 3], ['address', '203.0.113.5', 2], ['host', 'a1', 2]]); assert.deepStrictEqual(d.entities[0].incidents, ['i1', 'i2', 'i3']);
    assert.match(d.note, /does not show that the incidents are related, that one attack caused them, or that anything spread/); assert.deepStrictEqual(hh.logged[0], ['blast.shared', '30d', '3 shared entities']);
    for (const e of d.entities) assert.ok(!('compromised' in e) && !('impact' in e));
  } finally { hh.restore(); }
});
test('empty results, empty or loopback addresses, and an unknown range fall back safely', async () => {
  const hh = harness((sql) => (/m\.src_ip/.test(sql) ? [row('0.0.0.0', '0.0.0.0', ['i1', 'i2']), row('127.0.0.1', '127.0.0.1', ['i1', 'i2'])] : []));
  try {
    const d = await hh.routes.get('GET /blast/shared')(req({ range: 'forever' })); assert.strictEqual(d.range, '7d'); assert.strictEqual(hh.calls[0].params.d, 7); assert.deepStrictEqual(d.entities, []); assert.strictEqual(d.total, 0); assert.deepStrictEqual(hh.logged[0], ['blast.shared', '7d', '0 shared entities']);
    assert.strictEqual(hh.calls[0].params.lim, 30); await hh.routes.get('GET /blast/shared')(req({ limit: '9999' })); assert.strictEqual(hh.calls[hh.calls.length - 1].params.lim, 100);
  } finally { hh.restore(); }
});
test('a missing incident table and a failed read are stated, not shown as "nothing shared"', async () => {
  const quiet = console.error; console.error = () => {};
  try {
    let hh = harness(() => new Error("Code: 60. DB::Exception: Table siem.incident_members doesn't exist")); try { const d = await hh.routes.get('GET /blast/shared')(req()); assert.strictEqual(d.__status, 503); assert.match(d.error, /apply migration 009/); } finally { hh.restore(); }
    hh = harness(() => new Error('timeout')); try { const d = await hh.routes.get('GET /blast/shared')(req()); assert.strictEqual(d.__status, 502); assert.match(d.error, /could not be read/); assert.ok(!('entities' in d)); } finally { hh.restore(); }
  } finally { console.error = quiet; }
});
test('the SQL counts distinct incidents, ignores merged ones, filters by the range, and no alias reuses a column name (the ClickHouse alias trap)', () => {
  for (const [, expr, label] of mod._pure.KINDS) {
    const sql = mod._pure.sharedSql(expr, label); assert.match(sql, /uniqExact\(m\.incident_id\) AS inc_n/); assert.match(sql, /merged_into = ''/); assert.match(sql, /last_ts >= now\(\) - INTERVAL \{d:UInt32\} DAY/); assert.match(sql, /FROM siem\.incident_members FINAL/); assert.match(sql, /HAVING inc_n >= \{min:UInt32\}/);
    for (const alias of [...sql.matchAll(/ AS (\w+)/g)].map((x) => x[1]).filter((x) => x !== 'm')) assert.ok(!['asset_id', 'hostname', 'user', 'src_ip', 'dst_ip', 'incident_id', 'ts'].includes(alias), 'alias ' + alias + ' reuses a column name');
  }
});

// ------------------------------------------------------------------ the graph around one host, account or address (GET /blast/entity, blast.js entityGraph)
const Blast = require('../src/incident/blast');
const T = (m) => new Date(Date.parse('2026-11-26T12:00:00Z') - m * 60000).toISOString().replace('T', ' ').replace('Z', '');
const mem = (o) => ({ incident_id: 'i1', alert_id: 'al-1', at: T(30), rule_id: 'sshd-brute', level: 10, source: 'wazuh', asset_id: 'a1', hostname: 'web-01', user: 'root', src_ip: '203.0.113.5', dst_ip: '10.0.0.1', process: 'sshd', description: 'd', event_ids: ['ev-1'], ...o });
function entityHarness(over = {}) {
  const routes = new Map(); const perms = new Map(); mod({ get: (p, perm, fn) => { routes.set('GET ' + p, fn); perms.set('GET ' + p, perm); } }, (perm, fn) => [perm, fn]);
  const real = ch.query; const calls = []; const data = { members: [mem({}), mem({ incident_id: 'i2', alert_id: 'al-2', user: 'deploy', src_ip: '', dst_ip: '', process: '', event_ids: [] })], incidents: [{ incident_id: 'i1', title: 'SSH brute force', severity: 'high' }, { incident_id: 'i2', title: 'Odd sudo', severity: 'medium' }], events: [], assets: [{ asset_id: 'a1', host_name: 'web-01', host_ips: ['10.0.0.1'], os_n: 'Ubuntu', os_v: '22.04' }], owners: [], ...over };
  ch.query = async (sql, params) => { calls.push({ sql, params }); const k = /FROM siem\.incident_members FINAL WHERE/.test(sql) ? 'members' : /FROM siem\.incidents FINAL WHERE incident_id IN/.test(sql) ? 'incidents' : /FROM siem\.events/.test(sql) ? 'events' : /HAVING hasAny/.test(sql) ? 'owners' : /FROM siem\.assets WHERE asset_id IN/.test(sql) ? 'assets' : 'x'; if (data[k] instanceof Error) throw data[k]; if (!(k in data)) throw new Error('unexpected ' + sql.slice(0, 60)); return data[k]; };
  const logged = []; const realLog = audit.log; audit.log = (r, a, res, d) => logged.push([a, res, d]);
  return { get: (q) => routes.get('GET /blast/entity')({ user: { name: 'ann', role: 'analyst' }, query: q }), perms, calls, logged, data, restore: () => { ch.query = real; audit.log = realLog; } };
}
test('entity view: same read permission, validated input, audited', async () => {
  const hh = entityHarness(); try {
    assert.strictEqual(hh.perms.get('GET /blast/entity'), 'read');
    for (const bad of [{ type: 'process', id: 'x' }, { type: 'host', id: '' }, { type: 'host', id: '<script>' }, { type: 'host', id: 'a'.repeat(300) }, {}]) assert.strictEqual((await hh.get(bad)).__status, 400, JSON.stringify(bad).slice(0, 40));
    assert.strictEqual(hh.calls.length, 0, 'nothing is queried for an invalid request');
    const d = await hh.get({ type: 'host', id: 'web-01', range: '30d' }); assert.ok(!d.__status); assert.deepStrictEqual(hh.logged[0], ['blast.entity', 'host:web-01', '30d, 8 linked entities']); assert.strictEqual(hh.calls[0].params.d, 30); assert.strictEqual(hh.calls[0].params.id, 'web-01');
  } finally { hh.restore(); }
});
test('entity view: a host is centred; the incidents and alerts that name it, and what the same records name, are linked with their source records', async () => {
  const hh = entityHarness(); try {
    const d = await hh.get({ type: 'host', id: 'web-01' }); assert.deepStrictEqual(d.center, { id: 'h:a1', type: 'host', label: 'web-01' }); assert.strictEqual(d.mode, 'entity'); assert.deepStrictEqual(d.nodes.filter((n) => n.center).map((n) => n.id), ['h:a1']);
    const labels = (t) => d.nodes.filter((n) => n.type === t).map((n) => n.label).sort(); assert.deepStrictEqual(labels('incident'), ['Odd sudo', 'SSH brute force']); assert.deepStrictEqual(labels('alert'), ['sshd-brute', 'sshd-brute'], 'one node per alert that names the host');
    assert.deepStrictEqual(labels('account'), ['deploy', 'root']); assert.deepStrictEqual(labels('address'), ['203.0.113.5']); assert.deepStrictEqual(d.types.map((t) => t[0]), Blast.ENTITY_TYPES);
    assert.ok(d.edges.every((e) => e.fact === 'observed' && e.refs.length >= 1), 'every edge has its evidence'); assert.ok(d.edges.some((e) => e.kind === 'contains') && d.edges.some((e) => e.kind === 'names') && d.edges.some((e) => e.kind === 'alerted_on'));
    assert.deepStrictEqual(d.summary.confirmed.incident, 2); assert.match(d.note, /does not show that the entity was compromised, that the incidents are related, or that anything spread/); assert.strictEqual(d.coverage.length, 10);
    assert.ok(d.nodes.find((n) => n.id === 'u:root').entity.id === 'root' && d.nodes.find((n) => n.id === 'a:203.0.113.5').entity.type === 'address' && !d.nodes.find((n) => n.id === 'p:h:a1:sshd').entity);
  } finally { hh.restore(); }
});
test('entity view: accounts and addresses can be the centre; an unmatched or unrecorded entity has no centre, no nodes and no invented graph', async () => {
  const hh = entityHarness(); try {
    const acc = await hh.get({ type: 'account', id: 'ROOT' }); assert.strictEqual(acc.center.type, 'account'); assert.strictEqual(acc.center.label, 'root'); const adr = await hh.get({ type: 'address', id: '203.0.113.5' }); assert.strictEqual(adr.center.type, 'address');
    const memberCalls = hh.calls.filter((c) => /FROM siem\.incident_members FINAL WHERE/.test(c.sql)); assert.ok(/lower\(user\) = lower/.test(memberCalls[0].sql)); assert.ok(/src_ip = \{id:String\} OR dst_ip = \{id:String\}/.test(memberCalls[1].sql));
    hh.data.members = []; const none = await hh.get({ type: 'host', id: 'ghost-01' }); assert.strictEqual(none.center, null); assert.strictEqual(none.nodes.length, 0); assert.strictEqual(none.total_entities, 0); assert.match(none.gaps[0].text, /No stored alert of an incident in this time range names it/); assert.match(none.gaps[0].needs, /it is not shown as safe/);
    hh.data.members = [mem({ asset_id: 'a1', hostname: 'web-01' })]; const miss = await hh.get({ type: 'host', id: 'other' }); assert.strictEqual(miss.center, null, 'a host the records do not name is not drawn from the inventory');
  } finally { hh.restore(); }
});
test('entity view: an inventory address match stays inferred, and a partial or failed read is stated', async () => {
  const hh = entityHarness({ members: [mem({ dst_ip: '10.0.0.9', src_ip: '10.0.0.1' })], owners: [{ asset_id: 'a3', host_name: 'cache-01', host_ips: ['10.0.0.9'] }] }); const quiet = console.error; console.error = () => {};
  try {
    const d = await hh.get({ type: 'host', id: 'a1' }); const c = d.nodes.find((n) => n.label === 'cache-01'); assert.strictEqual(c.role, 'connected'); assert.strictEqual(c.fact, 'inferred'); assert.strictEqual(d.summary.inferred.host, 1); assert.ok(d.edges.find((e) => e.kind === 'inventory_match').fact === 'inferred');
    hh.data.events = new Error('timeout'); hh.data.members = [mem({ event_ids: ['ev-1'] })]; const part = await hh.get({ type: 'host', id: 'a1' }); assert.ok(!part.__status); assert.deepStrictEqual(part.notes, ['The linked events could not be read.']); assert.strictEqual(part.sources.find((s) => s.key === 'events').state, 'unavailable');
    hh.data.members = new Error("Code: 60. Table siem.incident_members doesn't exist"); assert.strictEqual((await hh.get({ type: 'host', id: 'a1' })).__status, 503); hh.data.members = new Error('boom'); const bad = await hh.get({ type: 'host', id: 'a1' }); assert.strictEqual(bad.__status, 502); assert.ok(!('nodes' in bad));
  } finally { console.error = quiet; hh.restore(); }
});
test('entity view: a large graph is limited without hiding evidence, and a truncated read says so', async () => {
  const members = Array.from({ length: 200 }, (_, i) => mem({ alert_id: 'al-' + i, incident_id: 'i' + (i % 7), src_ip: `198.51.100.${(i % 250) + 1}`, dst_ip: '', user: '', process: '', event_ids: [] }));
  const hh = entityHarness({ members, incidents: [] }); try {
    const d = await hh.get({ type: 'host', id: 'a1' }); assert.ok(d.nodes.length <= Blast.DEFAULT_LIMIT); assert.ok(d.hidden_nodes > 0); assert.strictEqual(d.hidden.length, d.hidden_nodes); assert.ok(d.nodes.some((n) => n.center), 'the centre is always drawn'); assert.strictEqual(d.nodes.filter((n) => n.type === 'incident').length, 7, 'every incident that names it stays');
    assert.ok(d.nodes.filter((n) => n.type === 'alert').length < members.length && d.hidden.some((x) => x.type === 'alert'), 'alerts are bounded by the view limit and the ones not drawn are listed'); assert.strictEqual(d.truncated, true); assert.match(d.truncated_note, /Only the 200 newest alerts/); assert.strictEqual(d.summary.confirmed.address, new Set(members.map((m) => m.src_ip)).size, 'the summary counts every entity, drawn or not');
    const more = await hh.get({ type: 'host', id: 'a1', limit: '120' }); assert.ok(more.nodes.length > d.nodes.length && more.hidden_nodes < d.hidden_nodes);
  } finally { hh.restore(); }
});

// ---- the investigation graph: alert and ATT&CK technique nodes, direction, limits, and what is never drawn
const bld = (o = {}) => Blast.build({ incident: { incident_id: 'inc-1', alert_count: 3 }, members: [mem({ mitre_ids: ['T1110'], mitre_tactics: ['Credential Access'] })], alerts: [], events: [], assets: [{ asset_id: 'a1', hostname: 'web-01', ips: ['10.0.0.1'], os: 'Ubuntu' }], ipOwner: new Map(), eventsWanted: 0, ...o });
const kinds = (d, t) => d.nodes.filter((n) => n.type === t);

test('an alert is a node (a detection) that names its host and is contained by the incident; its technique is a node only because the alert record carries it', () => {
  const d = bld(); const al = kinds(d, 'alert')[0]; const t = kinds(d, 'technique')[0]; const host = kinds(d, 'host')[0];
  assert.ok(al && t && host); assert.strictEqual(al.fact, 'observed'); assert.strictEqual(t.technique_id, 'T1110'); assert.deepStrictEqual(t.tactics.length > 0, true); assert.match(t.url, /^https:\/\/attack\.mitre\.org\/techniques\/T1110\/$/);
  const e = (kind) => d.edges.find((x) => x.kind === kind);
  assert.deepStrictEqual([e('contains').from, e('contains').to], ['inc', al.id]); assert.deepStrictEqual([e('names').from, e('names').to], [al.id, host.id]); assert.deepStrictEqual([e('mitre').from, e('mitre').to], [al.id, t.id]);
  assert.ok(e('mitre').refs[0].kind === 'alert' && e('mitre').refs[0].id === 'al-1', 'the mapping points at the alert record that carries it');
  assert.match(t.note, /not proof that this technique was used/); assert.notStrictEqual(t.role, 'affected'); assert.ok(!('affected' in t));
});

test('a technique is direct (observed) only when the rule\'s own metadata names it, and inferred when a statistical or AI detector does; neither says the technique was used', () => {
  const direct = bld({ members: [mem({ rule_id: 'wazuh-5710', mitre_ids: ['T1110'] })] }); const sx = bld({ members: [mem({ rule_id: 'sx-win-4625', mitre_ids: ['T1110'] })] }); const ai = bld({ members: [mem({ rule_id: 'ai-detector', mitre_ids: ['T1110'] })] });
  for (const [d, fact, conf] of [[direct, 'observed', 'medium'], [sx, 'observed', 'high'], [ai, 'inferred', 'low']]) { const t = kinds(d, 'technique')[0]; assert.strictEqual(t.fact, fact); assert.strictEqual(t.mapping_confidence, conf); assert.strictEqual(d.edges.find((x) => x.kind === 'mitre').fact, fact); assert.match(t.mapping_why, /./); }
  assert.strictEqual(ai.summary.inferred.technique, 1); assert.strictEqual(ai.summary.confirmed.technique, 0); assert.strictEqual(direct.summary.confirmed.technique, 1);
});

test('malformed, duplicate and excessive technique ids are ignored; nothing is guessed from behaviour; no host means no alert node and no technique', () => {
  const ids = ['T1110', 'T1110', 't1110', 'T11', 'T1110.1', '<script>', '../T1110', 'T1110.001', null, 5, ...Array.from({ length: 20 }, (_, i) => `T${1000 + i}`)];
  const d = bld({ members: [mem({ mitre_ids: ids })] }); const got = kinds(d, 'technique').map((n) => n.technique_id);
  assert.ok(got.includes('T1110') && got.includes('T1110.001')); assert.ok(!got.some((x) => /[^T0-9.]/.test(x) || x === 'T11' || x === 'T1110.1')); assert.strictEqual(new Set(got).size, got.length); assert.ok(got.length <= 8, 'at most 8 per alert');
  for (const m of [mem({ mitre_ids: 'T1110' }), mem({ mitre_ids: undefined }), mem({ mitre_ids: [] })]) assert.strictEqual(kinds(bld({ members: [m] }), 'technique').length, 0);
  const noHost = bld({ members: [mem({ asset_id: '', hostname: '', mitre_ids: ['T1110'] })] }); assert.strictEqual(kinds(noHost, 'technique').length, 0); assert.strictEqual(kinds(noHost, 'alert').length, 0, 'an alert that names no host is not drawn, and neither is its technique');
});

test('direction appears only where the evidence supports it: structural links and stated or worked-out connections; associations have none', () => {
  const d = bld({ members: [mem({ mitre_ids: ['T1110'], src_ip: '203.0.113.5', dst_ip: '10.0.0.1' })], events: [{ event_id: 'ev-1', at: T(31), family: 'network', asset_id: 'a1', hostname: 'web-01', user: '', process: 'curl', src_ip: '10.0.0.1', dst_ip: '203.0.113.9', data: JSON.stringify({ direction: 'outbound', dst_port: '443', proto: 'tcp' }) }], eventsWanted: 1 });
  const by = (k) => d.edges.filter((e) => e.kind === k);
  for (const k of ['contains', 'names', 'alerted_on', 'mitre']) assert.ok(by(k).length && by(k).every((e) => e.directed === true), k + ' is directed');
  for (const k of ['account', 'process']) assert.ok(by(k).length && by(k).every((e) => e.directed === false), k + ' has no direction');
  const worked = by('connection').find((e) => e.direction === 'inbound'); assert.strictEqual(worked.directed, true); assert.strictEqual(worked.direction_inferred, true); assert.match(worked.direction_basis, /worked out/);
  const stated = by('connection').find((e) => e.direction === 'outbound'); assert.strictEqual(stated.directed, true); assert.strictEqual(stated.direction_inferred, false); assert.match(stated.direction_basis, /stated by the record/);
  assert.ok(Blast.DIRECTED.mitre && Blast.DIRECTED.connection && !Blast.DIRECTED.named_in_record && !Blast.DIRECTED.inventory_match && !Blast.DIRECTED.account);
  const unknown = bld({ members: [mem({ src_ip: '203.0.113.5', dst_ip: '198.51.100.9' })] }); const n = unknown.edges.find((e) => e.kind === 'named_in_record'); assert.ok(n && n.directed === false, 'neither end is the host: no direction is claimed');
});

test('shared time, shared network or connectivity never links two entities: only a record that names both does', () => {
  const d = bld({ members: [mem({ alert_id: 'al-1', asset_id: 'a1', hostname: 'web-01', user: '', src_ip: '', dst_ip: '', process: '' }), mem({ alert_id: 'al-2', asset_id: 'a2', hostname: 'db-01', user: '', src_ip: '', dst_ip: '', process: '', at: T(30) })],
    assets: [{ asset_id: 'a1', hostname: 'web-01', ips: ['10.0.0.1'] }, { asset_id: 'a2', hostname: 'db-01', ips: ['10.0.0.2'] }, { asset_id: 'a3', hostname: 'idle-03', ips: ['10.0.0.3'] }] });
  const hosts = kinds(d, 'host'); assert.deepStrictEqual(hosts.map((h) => h.label).sort(), ['db-01', 'web-01'], 'a host nothing names is not drawn');
  assert.ok(!d.edges.some((e) => hosts.some((h) => h.id === e.from) && hosts.some((h) => h.id === e.to)), 'two hosts in the same minute and subnet are not linked');
  assert.ok(d.edges.every((e) => e.refs.length >= 1), 'every relationship has a source record');
});

test('empty and partial evidence is stated: no alert, no technique, no linked event', () => {
  const none = bld({ members: [] }); assert.strictEqual(none.nodes.length, 1); assert.ok(none.gaps.some((g) => /No alert records are stored/.test(g.text))); assert.strictEqual(none.summary.entities, 0);
  const noTech = bld({ members: [mem({ mitre_ids: [] })] }); assert.ok(noTech.gaps.some((g) => g.field === 'ATT&CK techniques' && /never means none occurred/.test(g.needs)));
  assert.strictEqual(noTech.coverage.find((c) => c.type === 'ATT&CK techniques').state, 'partial'); assert.strictEqual(bld().coverage.find((c) => c.type === 'ATT&CK techniques').state, 'collected');
  assert.match(bld().coverage.find((c) => c.type === 'ATT&CK techniques').note, /does not show the technique was used/);
});

test('type totals count every entity including the ones the limit hides, and the hidden list names them', () => {
  const members = Array.from({ length: 60 }, (_, i) => mem({ alert_id: 'al-' + i, src_ip: `198.51.100.${i + 1}`, dst_ip: '', user: '', process: '', mitre_ids: ['T1110'] }));
  const d = bld({ members, limit: 40 }); assert.strictEqual(d.type_totals.alert, 60); assert.strictEqual(d.type_totals.address, 60); assert.strictEqual(d.type_totals.technique, 1); assert.ok(d.hidden_nodes > 0);
  assert.strictEqual(d.nodes.length - 1 + d.hidden_nodes, d.total_entities); assert.ok(d.hidden.some((x) => x.type === 'alert') && d.hidden.every((x) => !d.nodes.some((n) => n.id === x.id)));
  assert.ok(d.nodes.some((n) => n.center) && d.nodes.filter((n) => n.role === 'affected').length === 1, 'the centre and the affected host always stay');
});

test('the entity query reads the technique columns, and both graph routes need only the read permission', async () => {
  assert.match(mod._pure.memberSql('host'), /mitre_ids, mitre_tactics/);
  const hh = entityHarness({ members: [mem({ mitre_ids: ['T1110'] })] }); try {
    assert.strictEqual(hh.perms.get('GET /blast/entity'), 'read'); assert.strictEqual(hh.perms.get('GET /blast/shared'), 'read'); assert.ok(auth.can('viewer', 'read'));
    const d = await hh.get({ type: 'host', id: 'a1' }); assert.ok(d.nodes.some((n) => n.type === 'technique' && n.technique_id === 'T1110')); assert.ok(d.type_totals && d.type_totals.technique === 1);
    assert.ok(hh.logged.some(([a]) => a === 'blast.entity'), 'audited');
  } finally { hh.restore(); }
});
