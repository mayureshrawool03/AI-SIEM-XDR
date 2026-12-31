'use strict';
// Blast radius graph geometry and evidence rules without a DOM (public/blastgraph.js, blast.js): a deterministic layout, edge directions, zoom, type counts, expansion and filtering.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const G = () => import('../public/blastgraph.js');
const B = () => import('../public/blast.js');
const pub = (f) => fs.readFileSync(path.join(__dirname, '..', 'public', f), 'utf8');

const node = (id, type, o = {}) => ({ id, type, label: id, fact: 'observed', count: 1, refs: [], first: '2026-11-30T08:00:00.000Z', last: '2026-11-30T08:10:00.000Z', ...o });
const edge = (from, to, kind = 'process', o = {}) => ({ id: `${from}>${to}:${kind}`, from, to, kind, label: kind, fact: 'observed', directed: false, count: 1, refs: [{ kind: 'alert', id: 'al-1' }], first: '2026-11-30T08:00:00.000Z', last: '2026-11-30T08:10:00.000Z', ...o });
const sample = (n = 40) => { const nodes = [node('inc', 'incident', { center: true }), ...Array.from({ length: n }, (_, i) => node('n' + i, ['host', 'account', 'process', 'address', 'alert', 'technique'][i % 6], { count: 1 + (i % 7) }))]; return { nodes, edges: nodes.slice(1).map((x, i) => edge(i < 6 ? 'inc' : 'n' + (i % 6), x.id)) }; };

test('the layout is deterministic: the same graph is always drawn the same way, the centre sits in the middle, nodes do not overlap', async () => {
  const { forceLayout, radius } = await G(); const { nodes, edges } = sample(60);
  const a = forceLayout(nodes, edges); const b = forceLayout(nodes.slice(), edges.slice());
  assert.deepStrictEqual([...a.pos], [...b.pos], 'identical input, identical positions'); assert.deepStrictEqual(a.pos.get('inc'), { x: 0, y: 0 });
  const list = [...a.pos].map(([id, p]) => [nodes.find((n) => n.id === id), p]); let overlaps = 0;
  for (let i = 0; i < list.length; i++) for (let j = i + 1; j < list.length; j++) if (Math.hypot(list[i][1].x - list[j][1].x, list[i][1].y - list[j][1].y) < radius(list[i][0]) + radius(list[j][0])) overlaps++;
  assert.strictEqual(overlaps, 0); assert.ok(a.bounds.maxX > a.bounds.minX && a.width > 0 && a.height > 0); for (const p of a.pos.values()) assert.ok(Number.isFinite(p.x) && Number.isFinite(p.y));
  assert.notDeepStrictEqual([...forceLayout(nodes.slice(0, 30), edges.slice(0, 29)).pos].length, [...a.pos].length);
});

test('a dragged node keeps its place when the graph is laid out again; an empty graph and edges to missing nodes are harmless', async () => {
  const { forceLayout } = await G(); const { nodes, edges } = sample(20); const pinned = new Map([['n3', { x: 500, y: -400 }]]);
  assert.deepStrictEqual(forceLayout(nodes, edges, { pinned }).pos.get('n3'), { x: 500, y: -400 });
  assert.deepStrictEqual(forceLayout([], []).pos.size, 0); assert.doesNotThrow(() => forceLayout(nodes, [...edges, edge('ghost', 'n1'), edge('n1', 'n1')]));
});

test('a large graph is laid out fast enough to stay interactive (300 entities)', async () => {
  const { forceLayout } = await G(); const { nodes, edges } = sample(300); const t = Date.now(); const l = forceLayout(nodes, edges); assert.ok(Date.now() - t < 2500, 'under 2.5 s'); assert.strictEqual(l.pos.size, 301);
});

test('an arrowhead is drawn only where the evidence gives a direction, hollow when the direction was worked out, and each relationship style is named', async () => {
  const { arrowOf, edgeStyle, edgeWord } = await G();
  assert.deepStrictEqual(arrowOf(edge('a', 'b', 'account')), { head: false, hollow: false }); assert.deepStrictEqual(arrowOf(edge('a', 'b', 'names', { directed: true })), { head: true, hollow: false });
  assert.deepStrictEqual(arrowOf(edge('a', 'b', 'connection', { directed: true, direction_inferred: true })), { head: true, hollow: true }); assert.deepStrictEqual(arrowOf({}), { head: false, hollow: false });
  assert.strictEqual(edgeStyle(edge('a', 'b', 'mitre')), 'mapping'); assert.strictEqual(edgeStyle(edge('a', 'b', 'inventory_match', { fact: 'inferred' })), 'inferred'); assert.strictEqual(edgeStyle(edge('a', 'b')), 'observed'); assert.strictEqual(edgeWord(edge('a', 'b', 'mitre')), 'mapped to'); assert.ok(edgeWord({ kind: 'new_kind', label: 'Something' }));
});

test('edge geometry stops at the node outlines so an arrowhead touches the node, and parallel relationships fan out', async () => {
  const { edgeGeometry, curveIndex } = await G(); const g = edgeGeometry({ x: 0, y: 0 }, { x: 100, y: 0 }, 14, 14, { arrow: true });
  assert.match(g.d, /^M15,0 L82,0$/); assert.strictEqual(g.angle, 0); assert.deepStrictEqual(g.mid, { x: 48.5, y: 0 });
  const c = edgeGeometry({ x: 0, y: 0 }, { x: 100, y: 0 }, 14, 14, { curve: 1 }); assert.match(c.d, /Q/); assert.notStrictEqual(c.mid.y, 0);
  assert.doesNotThrow(() => edgeGeometry({ x: 5, y: 5 }, { x: 5, y: 5 }, 14, 14, {}));
  const idx = curveIndex([edge('a', 'b', 'x'), edge('b', 'a', 'y'), edge('a', 'c', 'x')]); assert.strictEqual(idx.get('a>c:x'), 0); assert.notStrictEqual(idx.get('a>b:x'), idx.get('b>a:y')); assert.deepStrictEqual([idx.get('a>b:x'), idx.get('b>a:y')], [-0.5, 0.5]);
});

test('fit, zoom about the pointer, centre and the zoom limits behave', async () => {
  const { fit, zoomAt, centreOn, toGraph, ZOOM } = await G(); const bounds = { minX: -300, minY: -200, maxX: 300, maxY: 200 };
  const f = fit(bounds, 1000, 600, { top: 100, bottom: 50, left: 20, right: 20 }); assert.ok(f.k > 0 && f.k <= 1.4);
  const top = bounds.minY * f.k + f.ty; const bottom = bounds.maxY * f.k + f.ty; assert.ok(top >= 100 - 0.5 && bottom <= 600 - 50 + 0.5, 'the graph fits inside the space the controls leave');
  const z = zoomAt(f, 1.5, 400, 300); const before = toGraph(f, 400, 300); const after = toGraph(z, 400, 300); assert.ok(Math.abs(before.x - after.x) < 1e-6 && Math.abs(before.y - after.y) < 1e-6, 'the point under the pointer stays put');
  assert.strictEqual(zoomAt({ k: ZOOM.max, tx: 0, ty: 0 }, 5, 0, 0).k, ZOOM.max); assert.strictEqual(zoomAt({ k: ZOOM.min, tx: 0, ty: 0 }, 0.01, 0, 0).k, ZOOM.min);
  const c = centreOn(f, { x: 40, y: -20 }, 1000, 600); assert.deepStrictEqual([40 * c.k + c.tx, -20 * c.k + c.ty], [500, 300]); assert.ok(fit({ minX: 0, minY: 0, maxX: 0, maxY: 0 }, 1000, 600).k > 0);
});

test('the type filters show how many entities records name, how many are drawn and how many pass the filters', async () => {
  const { typeChips } = await G(); const { visible, stateOf, TYPE_IDS } = await B();
  const nodes = [node('inc', 'incident', { center: true }), node('h1', 'host'), node('h2', 'host'), node('a1', 'alert'), node('t1', 'technique')]; const d = { nodes, edges: [edge('inc', 'h1'), edge('h1', 't1')], types: [['host', 'Hosts'], ['alert', 'Alerts'], ['technique', 'ATT&CK techniques']], type_totals: { host: 5, alert: 1, technique: 1 }, summary: {} };
  const s = stateOf({ bt: 'host,technique' }, ['host', 'alert', 'technique']); const vis = visible(d, s); const chips = typeChips(d, vis, s, ['host', 'alert', 'technique']);
  const host = chips.find((c) => c.type === 'host'); assert.deepStrictEqual([host.total, host.drawn, host.shown, host.hidden, host.on], [5, 2, 2, 3, true], '3 hosts are named by records but not drawn (graph limit)');
  const alert = chips.find((c) => c.type === 'alert'); assert.deepStrictEqual([alert.on, alert.shown], [false, 0]); assert.strictEqual(chips.find((c) => c.type === 'technique').label, 'ATT&CK techniques'); assert.ok(TYPE_IDS.includes('technique'));
});

test('an expansion adds only what its own records name, never overwrites the centre, maps the same incident onto the centre, and can be removed', async () => {
  const { mergeGraph, applyExpansions } = await G();
  const base = { nodes: [node('inc', 'incident', { center: true, label: 'INC-1' }), node('h:a', 'host', { refs: [{ kind: 'alert', id: 'al-1' }] })], edges: [edge('inc', 'h:a', 'alerted_on', { directed: true })], summary: { keep: 1 } };
  const extra = { nodes: [node('h:a', 'host', { center: true, refs: [{ kind: 'alert', id: 'al-9' }], count: 4 }), node('inc:INC-1', 'incident', { incident_id: 'INC-1', label: 'Brute force title' }), node('inc:INC-2', 'incident', { incident_id: 'INC-2', label: 'Other' }), node('u:root', 'account')],
    edges: [edge('inc:INC-1', 'h:a', 'alerted_on', { directed: true }), edge('inc:INC-2', 'h:a', 'alerted_on', { directed: true }), edge('h:a', 'u:root', 'account'), edge('h:a', 'ghost', 'process')] };
  const m = mergeGraph(base, extra, 'web-01');
  assert.deepStrictEqual(m.added.nodes.sort(), ['inc:INC-2', 'u:root'], 'only new nodes; the same incident maps onto the centre; the host that was already there is not added again');
  assert.strictEqual(m.data.nodes.find((n) => n.id === 'h:a').center, undefined, 'a node already drawn keeps its own attributes'); assert.strictEqual(m.data.nodes.find((n) => n.id === 'inc').center, true);
  assert.ok(m.data.nodes.find((n) => n.id === 'h:a').refs.some((r) => r.id === 'al-9'), 'the new provenance is added'); assert.ok(m.data.nodes.filter((n) => n.type === 'incident').length === 2, 'the centre and the other incident only');
  assert.ok(!m.data.edges.some((e) => e.to === 'ghost' || e.from === 'ghost'), 'an edge to a node nobody drew is dropped'); assert.ok(m.data.edges.some((e) => e.id === 'inc>h:a:alerted_on') && m.data.edges.filter((e) => e.kind === 'alerted_on').length === 2);
  assert.ok(m.data.nodes.filter((n) => n.expanded_from).every((n) => n.expanded_from === 'web-01')); assert.deepStrictEqual(m.data.summary, base.summary, 'the summary still counts the original view');
  const two = applyExpansions(base, [{ entity: { label: 'web-01' }, data: extra }, { entity: { label: 'root' }, data: { nodes: [node('u:root', 'account'), node('p:x', 'process')], edges: [edge('u:root', 'p:x', 'run_by', { directed: true })] } }]);
  assert.ok(two.nodes.some((n) => n.id === 'p:x')); assert.strictEqual(applyExpansions(base, []).nodes.length, 2, 'removing every expansion gives the original graph back'); assert.strictEqual(mergeGraph(base, { nodes: [], edges: [] }, 'x').added.nodes.length, 0);
});

test('the detail of a relationship says how it is known, its direction and its source records, and nothing more', async () => {
  const { edgeDetail } = await G(); const nodes = [node('al:1', 'alert', { label: 'rule-5710', type_label: 'Alert' }), node('t:T1110', 'technique', { label: 'T1110', type_label: 'ATT&CK technique' }), node('h:a', 'host', { label: 'web-01' }), node('a:1.2.3.4', 'address', { label: '1.2.3.4' })];
  const d = { nodes, edges: [edge('al:1', 't:T1110', 'mitre', { directed: true, mapping_confidence: 'medium', basis: 'The rule names it.' }), edge('a:1.2.3.4', 'h:a', 'connection', { directed: true, direction: 'inbound', direction_inferred: true, direction_basis: 'worked out from the host\'s own inventory address; the record does not state a direction', count: 3 }), edge('h:a', 'a:1.2.3.4', 'named_in_record'), edge('a:1.2.3.4', 'h:a', 'inventory_match', { fact: 'inferred' })] };
  const m = edgeDetail(d, 'al:1>t:T1110:mitre'); assert.strictEqual(m.style, 'mapping'); assert.match(m.how, /Detection rule mapping \(medium\).*not proof the technique was used/); assert.match(m.direction, /From the alert to the technique/);
  const c = edgeDetail(d, 'a:1.2.3.4>h:a:connection'); assert.match(c.direction, /Directed inbound \(worked out/); assert.strictEqual(c.direction_inferred, true); assert.match(c.how, /3 stored records state it/); assert.deepStrictEqual(c.refs, [{ kind: 'alert', id: 'al-1' }]);
  assert.match(edgeDetail(d, 'h:a>a:1.2.3.4:named_in_record').direction, /No direction/); assert.match(edgeDetail(d, 'a:1.2.3.4>h:a:inventory_match').how, /Inferred: worked out from the asset inventory. A hypothesis, not confirmed impact/);
  assert.strictEqual(edgeDetail(d, 'nope'), null); assert.strictEqual(edgeDetail({ nodes: [], edges: [edge('x', 'y')] }, 'x>y:process'), null);
});

test('node details carry alert and technique facts, a technique link is only ever the MITRE address, and an expanded node says where it came from', async () => {
  const { detailOf } = await B(); const d = { nodes: [node('al:1', 'alert', { label: 'rule-5710', alert_id: 'al-1', rule_id: 'wazuh-5710', description: 'sshd: brute force', level: 10, expanded_from: 'db-01' }),
    node('t:T1110', 'technique', { label: 'T1110', technique_id: 'T1110', technique_name: 'Brute Force', tactics: ['Credential Access'], url: 'https://attack.mitre.org/techniques/T1110/', mapping_confidence: 'medium', mapping_why: 'The rule names it.' }),
    node('t:T9', 'technique', { label: 'T9', technique_id: 'T1111', url: 'https://evil.example/techniques/T1111/' })], edges: [edge('al:1', 't:T1110', 'mitre', { directed: true })] };
  const a = detailOf(d, 'al:1'); assert.deepStrictEqual([a.alert.id, a.alert.rule, a.expanded_from], ['al-1', 'wazuh-5710', 'db-01']); assert.strictEqual(a.relationships[0].directed, true); assert.strictEqual(a.relationships[0].kind, 'mitre');
  const t = detailOf(d, 't:T1110'); assert.strictEqual(t.technique.url, 'https://attack.mitre.org/techniques/T1110/'); assert.deepStrictEqual(t.technique.tactics, ['Credential Access']); assert.match(t.confidence, /does not show the technique was used/);
  assert.strictEqual(detailOf(d, 't:T9').technique.url, '', 'any address that is not the MITRE page is dropped'); assert.strictEqual(detailOf(d, 'missing'), null);
});

test('filters: an edge filter keeps only the nodes those edges reach, a type switch hides the type, the time window and the search narrow it, and the centre always stays', async () => {
  const { visible, stateOf } = await B(); const d = { nodes: [node('inc', 'incident', { center: true }), node('h', 'host'), node('a', 'address'), node('t', 'technique', { technique_id: 'T1110', label: 'T1110 Brute Force' }), node('old', 'account', { first: '2026-11-29T00:00:00.000Z', last: '2026-11-29T00:10:00.000Z' })],
    edges: [edge('inc', 'h', 'alerted_on'), edge('a', 'h', 'inventory_match', { fact: 'inferred' }), edge('h', 'old', 'account')], summary: { time_range: { first: '2026-11-29T00:00:00.000Z', last: '2026-11-30T08:10:00.000Z' } }, types: [['host', 'Hosts']] };
  const all = ['host', 'address', 'technique', 'account']; const inf = visible(d, stateOf({ bf: 'inferred' }, all)); assert.deepStrictEqual(inf.nodes.map((n) => n.id).sort(), ['a', 'h', 'inc']); assert.deepStrictEqual(inf.edges.map((e) => e.kind), ['inventory_match']);
  assert.ok(!visible(d, stateOf({ bt: 'host' }, all)).nodes.some((n) => n.type === 'address')); assert.ok(visible(d, stateOf({ bt: 'host' }, all)).nodes.some((n) => n.center));
  assert.deepStrictEqual([...visible(d, stateOf({ bq: 'brute' }, all)).matches], ['t'], 'a technique is found by its name'); assert.deepStrictEqual([...visible(d, stateOf({ bq: 't1110' }, all)).matches], ['t']);
  assert.ok(!visible(d, stateOf({ bfrom: '90' }, all)).nodes.some((n) => n.id === 'old'), 'a node whose records are all before the window is left out');
});

test('the address keeps the layout choice and drops anything else', async () => {
  const { stateOf, paramsOf, isDefault } = await B(); assert.strictEqual(stateOf({}).lay, 'network'); assert.strictEqual(stateOf({ blay: 'columns' }).lay, 'columns'); assert.strictEqual(stateOf({ blay: '3d' }).lay, 'network');
  assert.strictEqual(paramsOf(stateOf({ blay: 'columns' })).blay, 'columns'); assert.strictEqual(isDefault(stateOf({ blay: 'columns' })), false); assert.strictEqual(isDefault(stateOf({})), true);
});

test('the panel is accessible and honest: type chips are toggle buttons with counts, controls are labelled, there is a legend and a table, no 3D claim, and nothing is injected as HTML', () => {
  const src = pub('blastpanel.js');
  assert.match(src, /'aria-pressed': String\(x\.on\)/); assert.match(src, /role: 'toolbar'/); assert.match(src, /aria-label': 'Entity types: switch each on or off'/); for (const l of ['Zoom in', 'Zoom out', 'Fit the whole graph to the view', 'Layout', 'Reset filters, layout and view']) assert.ok(src.includes(l), l);
  assert.match(src, /Legend/); assert.match(src, /Hollow arrow: direction worked out, not stated/); assert.match(src, /Rule mapping to a technique \(not proof of use\)/); assert.match(src, /Table of relationships/); assert.match(src, /aria-live/);
  assert.match(src, /\/blast\/entity\?type=/); assert.match(src, /Expand from this entity/); assert.match(src, /Remove the expansion from/); assert.match(src, /not drawn \(limit/);
  assert.ok(!/innerHTML|insertAdjacentHTML|document\.write|eval\(|WebGL|three\.js/i.test(src), 'no HTML injection and no unfinished 3D'); assert.match(src, /statsBox\.replaceChildren\(\.\.\.\[[\s\S]*?\]\.filter\(Boolean\)\)/, 'a null child would print the word null');
  assert.match(pub('style.css'), /prefers-reduced-motion/); assert.match(pub('style.css'), /\.blast-chip:focus-visible/);
});
