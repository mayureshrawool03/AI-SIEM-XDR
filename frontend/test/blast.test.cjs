'use strict';
// Blast radius panel (public/blast.js, blastpanel.js and their wiring into the incident investigation page): filtering, search, layout, keyboard order, the table alternative, the wording of
// observed vs inferred, and the accessibility and safety properties of the markup. Pure functions and source checks, like the other console tests.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const load = () => import('../public/blast.js');
const pub = (f) => fs.readFileSync(path.join(__dirname, '..', 'public', f), 'utf8');

const node = (id, type, label, o = {}) => ({ id, type, label, type_label: type, fact: 'observed', role: '', first: '2026-11-26T10:00:00.000Z', last: '2026-11-26T10:10:00.000Z', count: 1, refs: [{ kind: 'alert', id: 'al-1', ts: '2026-11-26T10:00:00.000Z' }], ...o });
const edge = (from, to, kind, o = {}) => ({ id: `${from}>${to}:${kind}`, from, to, kind, label: kind, fact: 'observed', first: '2026-11-26T10:00:00.000Z', last: '2026-11-26T10:10:00.000Z', count: 1, refs: [{ kind: 'alert', id: 'al-1', ts: '2026-11-26T10:00:00.000Z' }], ...o });
const DATA = () => ({
  nodes: [node('inc', 'incident', 'inc-1', { center: true }), node('h:a1', 'host', 'web-01', { role: 'affected', asset_id: 'a1' }), node('u:root', 'account', 'root', { on_hosts: ['web-01'] }), node('p:h:a1:sshd', 'process', 'sshd', { pids: ['41'] }),
    node('a:203.0.113.5', 'address', '203.0.113.5', { roles: ['src'] }), node('s:203.0.113.5:22/tcp', 'service', '22/tcp'),
    node('h:a2', 'host', 'db-01', { role: 'connected', fact: 'inferred', first: '2026-11-26T10:08:00.000Z', last: '2026-11-26T10:10:00.000Z', refs: [] })],
  edges: [edge('inc', 'h:a1', 'alerted_on'), edge('h:a1', 'u:root', 'account'), edge('h:a1', 'p:h:a1:sshd', 'process'), edge('a:203.0.113.5', 'h:a1', 'connection', { direction: 'inbound', direction_basis: 'stated by the record' }), edge('a:203.0.113.5', 's:203.0.113.5:22/tcp', 'service'),
    edge('a:203.0.113.5', 'h:a2', 'inventory_match', { fact: 'inferred', first: '2026-11-26T10:08:00.000Z', refs: [{ kind: 'inventory', id: 'a2', ts: '' }] })],
  summary: { confirmed: { host: 1, account: 1, process: 1, address: 1, service: 1 }, inferred: { host: 1, account: 0, process: 0, address: 0, service: 0 }, time_range: { first: '2026-11-26T10:00:00.000Z', last: '2026-11-26T10:10:00.000Z' } },
  sources: [{ key: 'members', label: 'Alerts of this incident', state: 'used', count: 3, note: '' }, { key: 'process', label: 'Process telemetry', state: 'empty', count: 0, note: '' }],
});

test('the view state comes from the address and an edited link cannot select anything unknown', async () => {
  const B = await load(); const s = B.stateOf({ bt: 'host,bogus,process', bf: 'inferred', bk: 'connection;DROP', bfrom: '20', bto: '900', bq: 'x'.repeat(200), bn: 'h:a1' });
  assert.deepStrictEqual(s.types, ['host', 'process']); assert.strictEqual(s.fact, 'inferred'); assert.strictEqual(s.rel, 'connectionDROP'.replace(/[^a-z_]/g, '')); assert.strictEqual(s.from, 20); assert.strictEqual(s.to, 100); assert.strictEqual(s.q.length, 80); assert.strictEqual(s.sel, 'h:a1');
  assert.strictEqual(B.stateOf({ bn: '<script>' }).sel, ''); assert.strictEqual(B.stateOf({ bf: 'confirmed' }).fact, ''); assert.deepStrictEqual(B.stateOf({}).types, B.TYPE_IDS);
  assert.ok(B.isDefault(B.stateOf({}))); assert.deepStrictEqual(B.paramsOf(B.stateOf({})), {}); const p = B.paramsOf(s); assert.deepStrictEqual(B.stateOf(p), s, 'the state round-trips through the address');
});
test('filter by entity type: the incident stays, an edge needs both ends', async () => {
  const B = await load(); const d = DATA(); const v = B.visible(d, B.stateOf({ bt: 'host' }));
  assert.deepStrictEqual(v.nodes.map((n) => n.id).sort(), ['h:a1', 'h:a2', 'inc']); assert.deepStrictEqual(v.edges.map((e) => e.kind), ['alerted_on']);
  assert.strictEqual(B.visible(d, B.stateOf({})).nodes.length, 7); assert.strictEqual(B.visible(d, B.stateOf({})).edges.length, 6);
});
test('filter by basis and relationship: inferred-only shows just the inferred link and the nodes it joins; observed-only never shows the connected system', async () => {
  const B = await load(); const d = DATA(); const inf = B.visible(d, B.stateOf({ bf: 'inferred' }));
  assert.deepStrictEqual(inf.edges.map((e) => e.kind), ['inventory_match']); assert.deepStrictEqual(inf.nodes.map((n) => n.id).sort(), ['a:203.0.113.5', 'h:a2', 'inc']);
  const obs = B.visible(d, B.stateOf({ bf: 'observed' })); assert.ok(obs.edges.every((e) => e.fact === 'observed')); assert.ok(!obs.nodes.some((n) => n.id === 'h:a2'), 'a system known only by inference is not shown as observed');
  const rel = B.visible(d, B.stateOf({ bk: 'connection' })); assert.deepStrictEqual(rel.edges.map((e) => e.kind), ['connection']); assert.deepStrictEqual(rel.nodes.map((n) => n.id).sort(), ['a:203.0.113.5', 'h:a1', 'inc']);
});
test('filter by time range: the slider maps to the span of the evidence and hides what lies outside it', async () => {
  const B = await load(); const d = DATA(); const w = B.windowOf(d.summary.time_range, B.stateOf({ bfrom: '0', bto: '50' }));
  assert.strictEqual(w.from, Date.parse('2026-11-26T10:00:00.000Z')); assert.strictEqual(w.to, Date.parse('2026-11-26T10:05:00.000Z')); assert.strictEqual(w.full, false);
  const early = B.visible(d, B.stateOf({ bfrom: '0', bto: '50' })); assert.ok(!early.nodes.some((n) => n.id === 'h:a2'), 'the inferred match is only in the last minutes'); assert.ok(early.nodes.some((n) => n.id === 'h:a1'));
  const late = B.visible(d, B.stateOf({ bfrom: '90', bto: '100' })); assert.ok(late.nodes.some((n) => n.id === 'h:a2')); assert.strictEqual(B.windowOf(null, B.stateOf({})), null); assert.strictEqual(B.windowOf(d.summary.time_range, B.stateOf({})).full, true);
});
test('search marks matching entities (by name, type or process id) and selecting a node is part of the state', async () => {
  const B = await load(); const d = DATA();
  assert.deepStrictEqual([...B.visible(d, B.stateOf({ bq: 'SSH' })).matches], ['p:h:a1:sshd']); assert.deepStrictEqual([...B.visible(d, B.stateOf({ bq: '41' })).matches], ['p:h:a1:sshd']); assert.strictEqual(B.visible(d, B.stateOf({ bq: 'zzz' })).matches.size, 0);
  assert.deepStrictEqual([...B.visible(d, B.stateOf({ bq: 'network address' })).matches], ['a:203.0.113.5']); assert.strictEqual(B.visible(d, B.stateOf({})).matches, null);
});
test('the layout is deterministic, puts each type in its own column, and keeps every node apart', async () => {
  const B = await load(); const d = DATA(); const v = B.visible(d, B.stateOf({})); const a = B.layout(v.nodes, v.edges); const b = B.layout([...v.nodes].reverse(), v.edges);
  assert.deepStrictEqual([...a.pos].sort(), [...b.pos].sort(), 'the order of the input does not change the picture'); const xs = (t) => new Set(v.nodes.filter((n) => n.type === t).map((n) => a.pos.get(n.id).x)); for (const t of ['incident', 'host', 'account', 'address']) assert.strictEqual(xs(t).size, 1, t);
  assert.ok(a.pos.get('inc').x < a.pos.get('h:a1').x && a.pos.get('h:a1').x < a.pos.get('u:root').x && a.pos.get('u:root').x < a.pos.get('a:203.0.113.5').x);
  const pts = [...a.pos.values()].map((p) => `${p.x},${p.y}`); assert.strictEqual(new Set(pts).size, pts.length, 'no two nodes share a position'); assert.ok([...a.pos.values()].every((p) => p.y > 0 && p.y < a.height && p.x > 0 && p.x < a.width));
  assert.strictEqual(B.layout([], []).pos.size, 0);
});
test('keyboard order walks the picture column by column and wraps around', async () => {
  const B = await load(); const v = B.visible(DATA(), B.stateOf({})); const lay = B.layout(v.nodes, v.edges); const order = B.tabOrder(v.nodes, lay.pos);
  assert.strictEqual(order.length, 7); assert.strictEqual(order[0], 'inc'); assert.strictEqual(B.neighbour(order, order[0], -1), order[order.length - 1]); assert.strictEqual(B.neighbour(order, order[order.length - 1], 1), order[0]); assert.strictEqual(B.neighbour([], 'x', 1), '');
});
test('the summary words say what is confirmed and what is inferred, and never present an estimate as confirmed impact', async () => {
  const B = await load(); const d = DATA();
  assert.strictEqual(B.countsText(d.summary.confirmed), '1 affected host, 1 account, 1 process, 1 network address, 1 service or port'); assert.strictEqual(B.countsText({ host: 0, account: 0, process: 0, address: 0, service: 0 }), 'none');
  assert.match(B.inferredText(d.summary.inferred), /1 connected system \(inferred from the inventory\)/); assert.strictEqual(B.inferredText({ host: 0 }), 'none');
  assert.match(B.timeText(d.summary.time_range), /2026-11-26 10:00:00 UTC to 2026-11-26 10:10:00 UTC/); assert.match(B.timeText(null), /no record carries a time/); assert.match(B.sourcesText(d.sources), /Alerts of this incident \(3\)/); assert.ok(!/Process telemetry/.test(B.sourcesText(d.sources)), 'a source with no data is not listed as used');
});
test('node details list the evidence, the relationships and how the entity is known; an inferred one is not called confirmed', async () => {
  const B = await load(); const d = DATA(); const host = B.detailOf(d, 'h:a1');
  assert.strictEqual(host.fact, 'observed'); assert.match(host.confidence, /^Recorded: 1 stored record names it/); assert.strictEqual(host.href, '#/assets?asset=a1'); assert.strictEqual(host.relationships.length, 4); assert.strictEqual(host.refs[0].href, '#/open?panel=alert&id=al-1');
  const conn = host.relationships.find((r) => r.label === 'connection'); assert.strictEqual(conn.direction, 'inbound'); assert.strictEqual(conn.direction_basis, 'stated by the record'); assert.strictEqual(conn.other.label, '203.0.113.5');
  const db = B.detailOf(d, 'h:a2'); assert.strictEqual(db.fact, 'inferred'); assert.match(db.confidence, /Inferred, not confirmed.*does not show that this system was reached or affected/); assert.strictEqual(db.refs.length, 0); assert.strictEqual(db.relationships[0].refs[0].href, '#/assets?asset=a2');
  assert.strictEqual(B.detailOf(d, 'nope'), null); assert.strictEqual(B.detailOf(d, 'u:root').on_hosts[0], 'web-01'); assert.strictEqual(B.detailOf(d, 'p:h:a1:sshd').pids[0], '41');
});
test('the table carries the same relationships as the graph, plus entities with none, under the same filters', async () => {
  const B = await load(); const d = DATA(); const all = B.tableRows(d, B.visible(d, B.stateOf({})));
  assert.strictEqual(all.length, 6); assert.ok(all.every((r) => r.from && r.relation && r.fact && r.when)); assert.strictEqual(all.find((r) => r.relation === 'inventory_match').fact, 'Inferred'); assert.ok(all.filter((r) => r.fact === 'Observed').length === 5);
  const lone = B.tableRows(d, B.visible(d, B.stateOf({ bt: 'account' }))); assert.ok(lone.some((r) => /no relationship in the current filter/.test(r.relation)), 'an entity with no remaining relationship is still listed');
  assert.match(B.nodeLabel(d.nodes[6]), /host db-01.*connected system.*inferred, not confirmed.*1 record/); assert.match(B.nodeLabel(d.nodes[1]), /affected host, observed/);
});
test('the panel markup is keyboard operable and readable by a screen reader, shows the legend and the table, and never uses innerHTML', () => {
  const src = pub('blastpanel.js');
  assert.match(src, /tabindex: '0'/); assert.match(src, /role: 'button'/); assert.match(src, /'aria-pressed'/); assert.match(src, /'aria-label': B\.nodeLabel\(n\)/); assert.match(src, /ev\.key === 'Enter' \|\| ev\.key === ' '/); assert.match(src, /ArrowRight/); assert.match(src, /'Escape'/);
  assert.match(src, /role: 'group'/); assert.match(src, /same information is in the table below/); assert.match(src, /Table of relationships/); assert.match(src, /aria-live': 'polite'/); assert.match(src, /role: 'search'/);
  for (const label of ['Relationship basis', 'Relationship type', 'Time range start', 'Time range end', 'Find an entity', 'Select an entity']) assert.ok(src.includes(label), label);
  assert.match(src, /Reset filters, layout and view/); assert.match(src, /Observed|d\.legend/); assert.match(src, /What is not known, and what would show more/); assert.match(src, /No entity is linked to this view by its records/); assert.match(src, /no stored record names the chosen one/);
  assert.ok(!/innerHTML|insertAdjacentHTML|document\.write|eval\(/.test(src), 'labels from the data are only ever text'); assert.match(src, /I\.safeLink|safe\(/, 'links from the data are followed only inside the console');
  const css = pub('style.css'); assert.match(css, /\.blast-edge\.inferred \{[^}]*stroke-dasharray/); assert.match(css, /\.blast-node\.inferred \.blast-shape[^}]*stroke-dasharray/); assert.match(css, /\.blast-node:focus-visible \.blast-shape/); assert.match(css, /@media \(max-width: 1100px\) \{ \.blast-stage/);
});
test('the panel is a section of the incident page with its own address, and the page asks the API for it', async () => {
  const I = await import('../public/investigation.js'); assert.ok(I.TAB_IDS.includes('blast')); assert.strictEqual(I.TABS.find((t) => t[0] === 'blast')[1], 'Blast radius');
  const f = I.filtersOf({ id: 'inc-1', tab: 'blast', bt: 'host', bn: 'h:a1' }); assert.strictEqual(f.tab, 'blast'); assert.strictEqual(f.blast.bt, 'host'); assert.strictEqual(I.incidentHref('inc-1', 'blast', { bt: 'host', bn: 'h:a1' }), '#/incident?id=inc-1&tab=blast&bt=host&bn=h%3Aa1');
  const page = pub('investigationpage.js'); assert.match(page, /import \{ blastView \} from '\.\/blastpanel\.js'/); assert.match(page, /blast: \(d, c, ui\) => blastView\(d, c, \{ \.\.\.ui, entityHref:/);
});

// ------------------------------------------------------------------ the sidebar page, expansion, fit to view
const pageLogic = () => import('../public/blastpagelogic.js');
test('the Blast Radius page keeps its scope in the address and an edited link selects nothing unknown', async () => {
  const P = await pageLogic(); const c = P.filtersOf({ range: '30d', status: 'all', incident: 'inc-1', bl: '80', bt: 'host', bn: 'h:a1' });
  assert.deepStrictEqual([c.range, c.status, c.incident, c.limit, c.blast.bt, c.blast.bn], ['30d', 'all', 'inc-1', 80, 'host', 'h:a1']);
  const bad = P.filtersOf({ range: 'forever', status: 'x', incident: 'inc 1; DROP', bl: '99999' }); assert.deepStrictEqual([bad.range, bad.status, bad.incident, bad.limit], ['7d', 'open', '', 0]);
  assert.strictEqual(P.listQuery({ status: 'all', range: '7d' }), '?status=all&range=7d&sort=updated&limit=100'); assert.strictEqual(P.listQuery({ status: 'zzz', range: '24h' }), '?status=open&range=24h&sort=updated&limit=100');
  assert.match(P.optionText({ title: 'Brute force', severity: 'high', alert_count: 1 }), /Brute force \(high, 1 alert\)/); assert.match(P.optionText({ incident_id: 'i', alert_count: 3 }), /severity not set, 3 alerts/);
  for (const bad2 of ['javascript:alert(1)', 'https://evil.example', '//evil', '']) assert.strictEqual(P.safeLink(bad2), '#/incidents'); assert.strictEqual(P.safeLink('#/incident?id=i1&tab=blast'), '#/incident?id=i1&tab=blast');
});
test('the sidebar has a Blast Radius entry that opens the page, and the page reuses the incident panel instead of duplicating it', () => {
  const app = pub('app.js'); assert.match(app, /\['incidents', 'Incidents'\], \['blast', 'Blast Radius'\]/); assert.match(app, /import \{ blastPage \} from '\.\/blastpage\.js'/); assert.match(app, /blast: \(f\) => blastPage\(f, BLAST_UI\)/);
  const page = pub('blastpage.js'); assert.match(page, /import \{ blastView \} from '\.\/blastpanel\.js'/); assert.match(page, /\/incident\/\$\{encodeURIComponent\(c\.incident\)\}\/blast/); assert.match(page, /\/blast\/shared\?range=/); assert.match(page, /Open in incident investigation/);
  assert.match(page, /does not show|d\.note/); assert.match(page, /No incident in this scope/); assert.match(page, /No host, account or address is named by two or more incidents/); assert.ok(!/innerHTML|insertAdjacentHTML|eval\(/.test(page));
  assert.ok(!/function graphSvg|svg\(/.test(page), 'the page draws no graph of its own: it uses the shared panel');
});
test('large graphs are limited without hiding evidence: what is not drawn is listed and "show more" raises the limit; fit and zoom controls exist; an old incident says so', () => {
  const src = pub('blastpanel.js'); assert.match(src, /are not drawn/); assert.match(src, /List the entities that are not drawn/); assert.match(src, /ui\.setF\(\{ bl: String\(next\) \}\)/); assert.match(src, /Show \$\{Math\.min\(40, d\.hidden_nodes\)\} more/);
  for (const label of ['Zoom in', 'Zoom out', 'Fit the whole graph to the view']) assert.ok(src.includes(label), label); assert.match(src, /The newest record in this view is/); assert.match(src, /ui && ui\.addressOf/);
  const inv = pub('investigationpage.js'); assert.match(inv, /c\.tab === 'blast' && c\.limit \? `\?limit=\$\{c\.limit\}`/);
});
test('the incident section accepts only the limits the page offers', async () => {
  const I = await import('../public/investigation.js'); assert.strictEqual(I.filtersOf({ id: 'i', tab: 'blast', bl: '120' }).limit, 120); assert.strictEqual(I.filtersOf({ id: 'i', tab: 'blast', bl: '77' }).limit, 0); assert.strictEqual(I.filtersOf({ id: 'i' }).limit, 0);
});

// ------------------------------------------------------------------ entity-centred views, icons, coverage, pan, expand
const ENTITY = () => ({ center: { id: 'h:a1', type: 'host', label: 'web-01' }, types: [['incident', 'Incidents'], ['alert', 'Alerts'], ['host', 'Hosts'], ['account', 'Accounts'], ['process', 'Processes'], ['address', 'Network addresses'], ['service', 'Services / ports']],
  nodes: [node('h:a1', 'host', 'web-01', { center: true, role: 'affected', asset_id: 'a1', entity: { type: 'host', id: 'a1' } }), node('inc:i1', 'incident', 'Brute force', { incident_id: 'i1', severity: 'high' }), node('inc:i2', 'incident', 'sudo', { incident_id: 'i2' }), node('al:al-1', 'alert', 'r1', { alert_id: 'al-1', level: 10 }),
    node('u:root', 'account', 'root', { entity: { type: 'account', id: 'root' } }), node('a:203.0.113.5', 'address', '203.0.113.5', { entity: { type: 'address', id: '203.0.113.5' } })],
  edges: [edge('inc:i1', 'h:a1', 'alerted_on'), edge('inc:i2', 'h:a1', 'alerted_on'), edge('inc:i1', 'al:al-1', 'contains'), edge('al:al-1', 'h:a1', 'names'), edge('h:a1', 'u:root', 'account'), edge('a:203.0.113.5', 'h:a1', 'connection')],
  summary: { confirmed: { incident: 2, alert: 1, host: 1, account: 1, process: 0, address: 1, service: 0 }, inferred: { host: 0 }, time_range: { first: '2026-11-26T10:00:00.000Z', last: '2026-11-26T10:10:00.000Z' } }, sources: [] });
test('an entity-centred graph keeps its centre whatever the filters say, and only the types the view contains can be filtered', async () => {
  const B = await load(); const d = ENTITY(); assert.deepStrictEqual(B.typesOf(d), ['incident', 'alert', 'host', 'account', 'process', 'address', 'service']); assert.deepStrictEqual(B.typesOf({ types: [['host', 'Hosts'], ['bogus', 'x']] }), ['host']);
  const s = B.stateOf({ bt: 'account' }, B.typesOf(d)); const v = B.visible(d, s); assert.ok(v.nodes.some((n) => n.id === 'h:a1'), 'the centre stays'); assert.deepStrictEqual(v.nodes.map((n) => n.id).sort(), ['h:a1', 'u:root']);
  assert.deepStrictEqual(B.stateOf({ bt: 'incident' }, B.INCIDENT_VIEW_TYPES).types, B.INCIDENT_VIEW_TYPES, 'the incident view has no incident filter (the incident is its centre): an edited link cannot add one');
  assert.deepStrictEqual(B.paramsOf(B.stateOf({}, B.typesOf(d))), {}, 'the default selection of a view is not written to the address');
  assert.deepStrictEqual(B.paramsOf(B.stateOf({}, B.INCIDENT_VIEW_TYPES)), {});
});
test('the centre of the layout is the chosen entity, in its own column, whatever its type', async () => {
  const B = await load(); const d = ENTITY(); const v = B.visible(d, B.stateOf({}, B.typesOf(d))); const lay = B.layout(v.nodes, v.edges);
  const c = lay.pos.get('h:a1'); assert.strictEqual(c.col, 0); for (const n of v.nodes.filter((x) => !x.center)) assert.ok(lay.pos.get(n.id).x > c.x, n.id + ' is to the right of the centre');
  assert.ok(lay.pos.get('inc:i1').x < lay.pos.get('al:al-1').x && lay.pos.get('al:al-1').x < lay.pos.get('u:root').x, 'incidents, then alerts, then accounts'); assert.match(B.nodeLabel(d.nodes[0]), /^Centre of this view: host web-01/);
  assert.match(B.countsText(d.summary.confirmed), /2 incidents, 1 alert, 1 affected host, 1 account, 1 network address/);
});
test('a node that is a host, account or address can be expanded into its own graph; the centre, incidents, alerts, processes and services cannot', async () => {
  const B = await load(); const d = ENTITY(); const get = (id) => d.nodes.find((n) => n.id === id);
  assert.deepStrictEqual(B.expandable(get('u:root')), { type: 'account', id: 'root' }); assert.deepStrictEqual(B.expandable(get('a:203.0.113.5')), { type: 'address', id: '203.0.113.5' });
  for (const id of ['h:a1', 'inc:i1', 'al:al-1']) assert.strictEqual(B.expandable(get(id)), null, id);
  const det = B.detailOf(d, 'u:root'); assert.deepStrictEqual(det.entity, { type: 'account', id: 'root' }); assert.strictEqual(B.detailOf(d, 'h:a1').center, true); assert.match(B.detailOf(d, 'h:a1').confidence, /centred on/);
  const inc = B.detailOf(d, 'inc:i1'); assert.strictEqual(inc.incident_id, 'i1'); assert.strictEqual(inc.severity, 'high'); assert.strictEqual(B.detailOf(d, 'al:al-1').level, 10);
});
test('every entity type has an icon and a category, so colour is never the only cue', async () => {
  const B = await load(); for (const t of ['incident', 'alert', 'host', 'account', 'process', 'address', 'service', 'technique']) { assert.ok(/^M[\d\sMLHVACZ.,-]+$/i.test(B.ICONS[t]), t + ' has a path'); assert.ok(B.CATEGORY[t], t); assert.ok(B.TYPE_ORDER[t] >= 1, t); }
  assert.strictEqual(new Set(Object.values(B.ICONS)).size, 8, 'each icon is different');
  const src = pub('blastpanel.js'); for (const t of ['host', 'account', 'process', 'address', 'service', 'alert']) assert.ok(new RegExp(`type === '${t}'`).test(src), 'a shape for ' + t);
  const css = pub('style.css'); for (const t of ['host', 'account', 'process', 'address', 'service', 'incident', 'alert']) assert.ok(new RegExp(`\\.blast-icon\\.${t}`).test(css), 'icon colour for ' + t);
});
test('the panel never appends a possibly-null node (that would print the word null), and states what telemetry it has no data for, pans, and links each expandable node to its own view', () => {
  const src = pub('blastpanel.js'); assert.match(src, /\]\.filter\(Boolean\)\);\s+\/\/ Element\.append\(null\)/); assert.match(src, /Data coverage: what this view can and cannot show/); assert.match(src, /An entity type with no telemetry is not drawn and not guessed/); assert.match(src, /'wheel'/); assert.match(src, /pan = \{/); assert.match(src, /Tab to a node and press Enter/); assert.match(src, /'dblclick'/);
  assert.match(src, /Expand from this entity/); assert.match(src, /B\.expandable\(n\)/); assert.match(src, /ui\.entityHref/); assert.ok(!/innerHTML|insertAdjacentHTML|eval\(/.test(src));
  const page = pub('blastpage.js'); assert.match(page, /\/blast\/entity|P\.centerOf/); assert.match(page, /Centre on/); assert.match(page, /Host name or id, account, or IP address/); assert.match(page, /entityView/);
});
test('the page address names an entity centre only when the type and the id are valid', async () => {
  const P = await pageLogic(); const c = P.filtersOf({ etype: 'host', eid: 'web-01', range: '30d' }); assert.deepStrictEqual([c.etype, c.eid], ['host', 'web-01']);
  assert.deepStrictEqual(P.centerOf(c), { kind: 'entity', type: 'host', id: 'web-01', path: '/blast/entity?type=host&id=web-01&range=30d' }); assert.strictEqual(P.centerOf(P.filtersOf({ incident: 'inc-1' })).path, '/incident/inc-1/blast'); assert.strictEqual(P.centerOf(P.filtersOf({})), null);
  for (const bad of [{ etype: 'process', eid: 'x' }, { etype: 'host', eid: '<script>' }, { etype: 'host', eid: '' }, { etype: 'host', eid: 'a'.repeat(300) }]) { const b = P.filtersOf(bad); assert.deepStrictEqual([b.etype, b.eid], ['', ''], JSON.stringify(bad).slice(0, 40)); }
  assert.strictEqual(P.entityHref({ type: 'address', id: '203.0.113.5' }, { range: '7d' }), '#/blast?etype=address&eid=203.0.113.5&range=7d'); assert.strictEqual(P.safeLink(P.entityHref({ type: 'account', id: 'a b@c' }, { range: '7d' })), P.entityHref({ type: 'account', id: 'a b@c' }, { range: '7d' }));
});
