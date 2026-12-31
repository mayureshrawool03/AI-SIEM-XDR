// Blast radius: an interactive investigation graph of what the records of an incident (or of one chosen entity) name, with the evidence behind every node and relationship one click away.
// Observed (solid), inferred (dashed amber) and rule-mapped (dotted violet) are kept apart everywhere; an arrowhead appears only where the evidence gives a direction (hollow = worked out, not stated).
// The picture is never the only way to read it: every node is a keyboard-focusable button with a spoken label, every relationship is listed in the detail panel and in a table, and nothing is
// drawn that no stored record names. The geometry that needs no DOM is in blastgraph.js, the data rules in blast.js (both tested).
import { h, svg, table, empty, api } from './lib.js';
import * as B from './blast.js';
import * as G from './blastgraph.js';
import * as I from './investigation.js';

const badge = (cls, text, title) => h('span', { class: 'badge ' + cls, title: title || null }, text);
const muted = (t) => h('div', { class: 'muted small' }, t);
const safe = (href) => (href ? I.safeLink(href) : '');
const when = (iso) => (iso ? String(iso).replace('T', ' ').replace(/\.\d+Z?$/, '').replace('Z', '') + ' UTC' : 'not recorded');
const short = (s, n) => (String(s).length > n ? String(s).slice(0, n - 1) + '…' : String(s));
const MAX_PLAIN_LABELS = 60;              // above this many nodes only the centre, the selection, its neighbours and search matches are labelled
const WIDE = 150;                        // above this many nodes the picture says it is in compact mode

/** the smallest range of the entity API that still reaches the oldest record of this view */
function rangeFor(d, c) {
  if (c && c.range) return c.range; if (['24h', '7d', '30d'].includes(d.range)) return d.range; const first = Date.parse((d.summary && d.summary.time_range && d.summary.time_range.first) || ''); if (!Number.isFinite(first)) return '7d';
  const days = (Date.now() - first) / 86400000; return days <= 1 ? '24h' : days <= 7 ? '7d' : '30d';
}

/** d0: the answer of GET /incident/:id/blast or /blast/entity; c: { id, blast, limit, range? }; ui: { setF, addressOf, entityHref } */
export function blastView(d0, c, ui) {
  const out = h('div', { class: 'blast blast-v2' });
  let d = d0; let expansions = []; const pinned = new Map(); let tf = { k: 1, tx: 0, ty: 0 }; let userMoved = false; let layKey = ''; let lay = null; let selEdge = '';
  let typeIds = B.typesOf(d0); let state = B.stateOf(c.blast || {}, typeIds); let labels = true; let edgeLabels = null; const total0 = () => d.nodes.filter((n) => !n.center).length;
  out.append(...[h('div', { class: 'notice', role: 'status', style: { borderLeftColor: 'var(--accent)' } }, d.note), staleNotice(d, c)].filter(Boolean));          // Element.append(null) would write the text "null"
  if (!total0()) { out.append(summaryCard(d), emptyState(d)); return out; }

  const status = h('div', { class: 'blast-status sr', role: 'status', 'aria-live': 'polite' });
  const stage = h('div', { class: 'blast-stage' }); const canvas = h('div', { class: 'blast-canvas', tabindex: '0', role: 'group', 'aria-label': 'Blast radius graph. Tab to a node and press Enter to select it. Arrow keys move between nodes, plus and minus zoom, 0 fits the graph to the view, Escape clears the selection. The same information is in the table below the graph.' });
  const svgBox = h('div', { class: 'blast-svgbox' }); const detailBox = h('aside', { class: 'blast-detail panel', 'aria-label': 'Selected entity or relationship' });
  const chipsBox = h('div', { class: 'blast-ov blast-ov-tl' }); const toolsBox = h('div', { class: 'blast-ov blast-ov-tr', role: 'toolbar', 'aria-label': 'Graph controls' }); const legendBox = h('div', { class: 'blast-ov blast-ov-bl' }); const statsBox = h('div', { class: 'blast-ov blast-ov-br', 'aria-hidden': 'true' });
  canvas.append(svgBox, chipsBox, toolsBox, legendBox, statsBox); stage.append(canvas, detailBox);
  const filters = h('div', { class: 'toolbar blast-controls', role: 'search' }); const expBox = h('div', { class: 'blast-expansions' }); const more = h('div', {}); const tableBox = h('details', { class: 'panel blast-table' });
  out.append(stage, expBox, filters, status, summaryCard(d), more, tableBox, gaps(d), coverageCard(d));

  const sync = () => { try { history.replaceState(null, '', ui && ui.addressOf ? ui.addressOf({ ...B.paramsOf(state), ...(c.limit ? { bl: c.limit } : {}) }) : I.incidentHref(c.id, 'blast', { ...B.paramsOf(state), ...(c.limit ? { bl: c.limit } : {}) })); } catch { /* the address is a convenience */ } };
  const set = (patch, focusId) => { state = { ...state, ...patch }; sync(); draw(); if (focusId) { const el = svgBox.querySelector(`[data-node="${CSS.escape(focusId)}"]`); if (el) el.focus(); } };
  const announce = (t) => { status.textContent = t; };

  // ---- search (inside the canvas), filters (below it)
  const q = h('input', { type: 'search', placeholder: 'Find an entity…', value: state.q, 'aria-label': 'Find an entity', oninput: (e) => { state = { ...state, q: e.target.value }; sync(); draw(true); },
    onkeydown: (e) => { if (e.key === 'Enter' && lastVis.matches && lastVis.matches.size) { const first = [...lastVis.matches][0]; set({ sel: first }, first); centreOnNode(first); } } });
  const factSel = h('select', { 'aria-label': 'Relationship basis', onchange: (e) => set({ fact: e.target.value }) }, B.FACTS.map(([v, l]) => h('option', { value: v, selected: state.fact === v }, l)));
  const relSel = h('select', { 'aria-label': 'Relationship type', onchange: (e) => set({ rel: e.target.value }) }, h('option', { value: '' }, 'Any relationship'), d.relations.map((r) => h('option', { value: r.key, selected: state.rel === r.key }, `${r.label} (${r.fact})`)));
  const fromR = h('input', { type: 'range', min: 0, max: 100, value: state.from, 'aria-label': 'Time range start', oninput: (e) => set({ from: Math.min(Number(e.target.value), state.to) }) });
  const toR = h('input', { type: 'range', min: 0, max: 100, value: state.to, 'aria-label': 'Time range end', oninput: (e) => set({ to: Math.max(Number(e.target.value), state.from) }) });
  const winText = h('span', { class: 'muted small blast-win' });
  const pick = h('select', { 'aria-label': 'Select an entity', onchange: (e) => { if (e.target.value) { set({ sel: e.target.value }, e.target.value); centreOnNode(e.target.value); } } });
  filters.append(h('label', {}, 'Basis ', factSel), h('label', {}, 'Relationship ', relSel), h('label', { class: 'blast-time' }, 'Time ', fromR, toR, winText), h('label', {}, 'Select ', pick));

  // ---- toolbar
  const size = () => { const r = svgBox.getBoundingClientRect(); return { w: r.width || 1000, h: r.height || 640 }; };
  const applyTf = () => { const vp = svgBox.querySelector('.blast-vp'); if (vp) vp.setAttribute('transform', `translate(${tf.tx.toFixed(1)},${tf.ty.toFixed(1)}) scale(${tf.k.toFixed(4)})`); };
  const fitView = () => { if (!lay) return; const s = size(); const stacked = typeof window.matchMedia === 'function' && window.matchMedia('(max-width: 760px)').matches; tf = G.fit(lay.bounds, s.w, s.h, stacked ? { top: 24, bottom: 24, left: 16, right: 16 } : { top: 132, bottom: 52, left: 24, right: 24 }); userMoved = false; applyTf(); };
  const zoomBy = (f) => { const s = size(); tf = G.zoomAt(tf, f, s.w / 2, s.h / 2); userMoved = true; applyTf(); };
  const centreOnNode = (id) => { if (!lay || !lay.pos.has(id)) return; const s = size(); tf = G.centreOn(tf, lay.pos.get(id), s.w, s.h); userMoved = true; applyTf(); };
  const btn = (text, label, fn, extra = {}) => h('button', { type: 'button', class: 'blast-tool', 'aria-label': label, title: label, onclick: fn, ...extra }, text);
  const layoutSel = h('select', { 'aria-label': 'Layout', title: 'Layout', onchange: (e) => { pinned.clear(); set({ lay: e.target.value }); } }, [['network', 'Network'], ['columns', 'Layered']].map(([v, l]) => h('option', { value: v, selected: state.lay === v }, l)));
  const labelsBtn = h('button', { type: 'button', class: 'blast-tool', 'aria-pressed': 'true', title: 'Show or hide the names of entities', onclick: () => { labels = !labels; labelsBtn.setAttribute('aria-pressed', String(labels)); draw(); } }, 'Names');
  const edgeBtn = h('button', { type: 'button', class: 'blast-tool', 'aria-pressed': 'false', title: 'Show or hide the relationship names on the lines', onclick: () => { edgeLabels = !(edgeLabels === null ? lastEdgeLabelDefault : edgeLabels); draw(); } }, 'Relationships');
  const reset = btn('Reset', 'Reset filters, layout and view', () => { state = B.stateOf({}, typeIds); pinned.clear(); labels = true; edgeLabels = null; selEdge = ''; fromR.value = 0; toR.value = 100; q.value = ''; factSel.value = ''; relSel.value = ''; layoutSel.value = 'network'; sync(); draw(); });
  toolsBox.append(btn('+', 'Zoom in', () => zoomBy(1.25)), btn('−', 'Zoom out', () => zoomBy(0.8)), btn('Fit', 'Fit the whole graph to the view', fitView), layoutSel, labelsBtn, edgeBtn, reset);
  let lastEdgeLabelDefault = true;

  // ---- the legend (collapsible) and the type chips with counts
  legendBox.append(legend(d));
  function chips(vis) {
    const cs = G.typeChips(d, vis, state, typeIds);
    chipsBox.replaceChildren(h('label', { class: 'blast-search' }, h('span', { class: 'sr' }, 'Find an entity'), q),
      h('div', { class: 'blast-chips', role: 'group', 'aria-label': 'Entity types: switch each on or off' }, cs.map((x) => h('button', { type: 'button', class: 'blast-chip ' + x.type + (x.on ? ' on' : ''), 'aria-pressed': String(x.on), title: `${x.label}: ${x.total} named by records, ${x.drawn} drawn${x.hidden ? `, ${x.hidden} not drawn (graph limit)` : ''}`,
        onclick: () => { const on = state.types.includes(x.type); const next = on ? state.types.filter((t) => t !== x.type) : [...state.types, x.type]; set({ types: next.length ? next : state.types }); } },
        svg('svg', { width: 16, height: 16, viewBox: '0 0 24 24', 'aria-hidden': 'true' }, svg('path', { d: B.ICONS[x.type] || '', class: 'blast-icon ' + x.type })), h('span', { class: 'blast-chip-n' }, String(x.on ? x.shown : 0)), ' ', x.label, x.hidden ? h('span', { class: 'blast-chip-h' }, ` +${x.hidden}`) : null))));
  }

  // ---- drawing
  let lastVis = { matches: null };
  function layoutFor(vis) {
    const key = `${state.lay}|${vis.nodes.map((n) => n.id).sort().join(',')}|${vis.edges.length}`;
    if (key === layKey && lay) return lay; layKey = key;
    if (state.lay === 'columns') {
      const l = B.layout(vis.nodes, vis.edges); const pos = new Map([...l.pos].map(([id, p]) => [id, { x: p.x, y: p.y }])); const R = 20;
      lay = { pos, width: l.width, height: l.height, bounds: { minX: -R, minY: 0, maxX: l.width + R, maxY: l.height } };
    } else lay = G.forceLayout(vis.nodes, vis.edges, { pinned });
    userMoved = false; return lay;
  }
  function draw(keepFocus) {
    const vis = B.visible(d, state); lastVis = vis; const prevKey = layKey; layoutFor(vis); const L = lay; const byId = new Map(vis.nodes.map((n) => [n.id, n])); const nodeCount = vis.nodes.length;
    const win = vis.window; winText.textContent = win ? (win.full ? 'whole incident' : `${when(new Date(win.from).toISOString())} to ${when(new Date(win.to).toISOString())}`) : 'no record carries a time';
    const shownEntities = vis.nodes.filter((n) => n.center !== true).length; const totalEnt = total0(); const filtered = !B.isDefault(state);
    announce(`Showing ${shownEntities} of ${totalEnt} entities and ${vis.edges.length} relationships${filtered ? ' (filtered)' : ''}${state.q ? `; ${vis.matches ? vis.matches.size : 0} match "${state.q}"` : ''}.`);
    lastEdgeLabelDefault = vis.edges.length <= 14; const showEdgeLabels = edgeLabels === null ? lastEdgeLabelDefault : edgeLabels; edgeBtn.setAttribute('aria-pressed', String(showEdgeLabels));
    pick.replaceChildren(h('option', { value: '' }, 'Choose…'), ...vis.nodes.map((n) => h('option', { value: n.id, selected: state.sel === n.id }, `${n.type_label || n.type}: ${n.label}`)));
    chips(vis);
    statsBox.replaceChildren(...[h('div', {}, `${shownEntities} entit${shownEntities === 1 ? 'y' : 'ies'} · ${vis.edges.length} relationship${vis.edges.length === 1 ? '' : 's'}`), d.hidden_nodes ? h('div', { class: 'blast-warn' }, `${d.hidden_nodes} not drawn (limit ${d.limit})`) : null,
      nodeCount > WIDE ? h('div', { class: 'blast-warn' }, 'Large graph: compact labels') : null, filtered ? h('div', {}, 'filtered') : null].filter(Boolean));
    svgBox.replaceChildren(graphSvg(d, vis, L, byId, showEdgeLabels));
    if (prevKey !== layKey || !userMoved) { if (prevKey !== layKey && !userMoved) fitView(); } applyTf();
    const selNode = state.sel && vis.nodes.some((n) => n.id === state.sel) ? B.detailOf(d, state.sel) : null; const selE = !selNode && selEdge ? G.edgeDetail(d, selEdge) : null;
    detailBox.replaceChildren(selNode ? detail(selNode, (id) => set({ sel: id }, id), (id) => { selEdge = id; state = { ...state, sel: '' }; draw(); }, expand, expansionOf(selNode), ui) : selE ? edgeView(selE, (id) => set({ sel: id }, id)) : h('div', {}, h('h3', {}, 'Entity details'), muted('Select an entity or a line in the graph (click, or Tab to a node and press Enter), or choose one in the list below the graph. Its identifiers, relationships, times and the records that state them appear here.')));
    expBox.replaceChildren(...expansions.map((x, i) => h('span', { class: 'blast-exp' }, `Expanded from ${G.expansionLabel(x)}: +${x.added.nodes} entit${x.added.nodes === 1 ? 'y' : 'ies'}, +${x.added.edges} relationship${x.added.edges === 1 ? '' : 's'} `, h('button', { class: 'lnk', onclick: () => removeExpansion(i), 'aria-label': 'Remove the expansion from ' + G.expansionLabel(x) }, 'Remove'))));
    tableBox.replaceChildren(h('summary', {}, `Table of relationships (${B.tableRows(d, vis).length} rows): the same information as the graph`), tableOf(d, vis, (id) => set({ sel: id }, id)));
    if (keepFocus) q.focus();
  }
  const expansionOf = (n) => (n.entity && n.entity.type ? { entity: n.entity, done: expansions.some((x) => x.entity.type === n.entity.type && String(x.entity.id).toLowerCase() === String(n.entity.id).toLowerCase()) } : null);

  /** progressive expansion: read the records that name this entity (the entity API) and add what they name to the graph on screen. Nothing is added that a stored record does not name. */
  async function expand(ent, label) {
    if (expansions.some((x) => x.entity.type === ent.type && String(x.entity.id).toLowerCase() === String(ent.id).toLowerCase())) return;
    announce(`Reading the records that name ${ent.type} ${label}…`);
    try {
      const x = await api(`/blast/entity?type=${encodeURIComponent(ent.type)}&id=${encodeURIComponent(ent.id)}&range=${rangeFor(d0, c)}&limit=40`);
      const merged = G.mergeGraph(d, x, label); if (!merged.added.nodes.length && !merged.added.edges.length) { announce(`No further entity is named by the records of ${ent.type} ${label} in this range.`); expansions.push({ entity: { ...ent, label }, data: x, added: { nodes: 0, edges: 0 } }); draw(); return; }
      expansions.push({ entity: { ...ent, label }, data: x, added: { nodes: merged.added.nodes.length, edges: merged.added.edges.length } }); rebuild(); announce(`Added ${merged.added.nodes.length} entities and ${merged.added.edges.length} relationships named by records of ${ent.type} ${label}.`);
    } catch (e) { announce(`Could not read the records of ${ent.type} ${label}: ${e.message}`); }
  }
  function rebuild() { d = G.applyExpansions(d0, expansions); for (const n of d.nodes) if (!n.center && !typeIds.includes(n.type)) { typeIds = [...typeIds, n.type]; state = { ...state, all: [...state.all, n.type], types: [...state.types, n.type] }; } layKey = ''; draw(); }
  function removeExpansion(i) { expansions = expansions.filter((_, j) => j !== i); const keepIds = new Set(d0.nodes.map((n) => n.id)); if (state.sel && !keepIds.has(state.sel)) state = { ...state, sel: '' }; rebuild(); }

  // ---- the SVG
  function graphSvg(data, vis, L, byId, showEdgeLabels) {
    const { pos } = L; const order = B.tabOrder(vis.nodes, new Map([...pos].map(([id, p]) => [id, { col: Math.round(p.x / 60), row: Math.round(p.y / 60) }])));
    const around = state.sel ? new Set([state.sel, ...vis.edges.filter((e) => e.from === state.sel || e.to === state.sel).flatMap((e) => [e.from, e.to])]) : (selEdge ? new Set(vis.edges.filter((e) => e.id === selEdge).flatMap((e) => [e.from, e.to])) : null);
    const dimNode = (n) => (around && !around.has(n.id)) || (vis.matches && !vis.matches.has(n.id) && !n.center);
    const root = svg('svg', { class: 'blast-svg' + (vis.nodes.length > WIDE ? ' dense' : ''), role: 'presentation', width: '100%', height: '100%' });
    const defs = svg('defs', {}); for (const [name, cls] of [['observed', 'observed'], ['inferred', 'inferred'], ['mapping', 'mapping'], ['hollow', 'hollow']]) defs.append(svg('marker', { id: 'bm-' + name, viewBox: '0 0 10 10', refX: '8', refY: '5', markerWidth: '8', markerHeight: '8', orient: 'auto-start-reverse', class: 'blast-arrow ' + cls }, svg('path', { d: 'M1,1 L9,5 L1,9 Z' })));
    root.append(defs, svg('rect', { class: 'blast-bg', x: '-100000', y: '-100000', width: '200000', height: '200000' }));
    const vp = svg('g', { class: 'blast-vp' }); const gEdges = svg('g', { 'aria-hidden': 'true' }); const gEdgeLabels = svg('g', { 'aria-hidden': 'true' }); const gNodes = svg('g', {}); vp.append(gEdges, gEdgeLabels, gNodes); root.append(vp);
    const curve = G.curveIndex(vis.edges); const edgeEls = new Map(); const nodeEls = new Map(); const nodeRad = new Map(vis.nodes.map((n) => [n.id, G.radius(n)]));
    const drawEdge = (e) => {
      const a = pos.get(e.from); const b = pos.get(e.to); if (!a || !b) return null; const ar = G.arrowOf(e); const geo = G.edgeGeometry(a, b, nodeRad.get(e.from), nodeRad.get(e.to), { curve: curve.get(e.id) || 0, arrow: ar.head });
      const sel = selEdge === e.id; const on = (state.sel && (e.from === state.sel || e.to === state.sel)) || sel; const cls = `blast-edge ${G.edgeStyle(e)}${on ? ' on' : ''}${around && !on ? ' dim' : ''}${sel ? ' selected' : ''}`;
      const marker = ar.head ? `url(#bm-${ar.hollow ? 'hollow' : G.edgeStyle(e)})` : null; const g = svg('g', { class: 'blast-edge-g', 'data-edge': e.id });
      const line = svg('path', { d: geo.d, class: cls, 'marker-end': marker }); const hit = svg('path', { d: geo.d, class: 'blast-edge-hit', onclick: (ev) => { ev.stopPropagation(); selEdge = selEdge === e.id ? '' : e.id; state = { ...state, sel: '' }; sync(); draw(); } });
      hit.append(svg('title', {}, `${byId.get(e.from).label} ${G.edgeWord(e)} ${byId.get(e.to).label}: ${e.fact === 'inferred' ? 'inferred' : e.kind === 'mitre' ? 'rule mapping' : 'observed'}${e.directed ? (e.direction_inferred ? ', direction worked out from the inventory' : ', directed') : ', no direction'}. Click for details.`));
      g.append(line, hit); gEdges.append(g);
      if (showEdgeLabels || on) { const t = svg('text', { x: geo.mid.x, y: geo.mid.y - 4, class: 'blast-elabel' + (around && !on ? ' dim' : ''), 'text-anchor': 'middle' }, G.edgeWord(e)); gEdgeLabels.append(t); edgeEls.set(e.id, { line, hit, label: t }); } else edgeEls.set(e.id, { line, hit, label: null });
      return geo;
    };
    for (const e of vis.edges) drawEdge(e);
    const redrawEdgesOf = (id) => {
      for (const e of vis.edges) { if (e.from !== id && e.to !== id) continue; const els = edgeEls.get(e.id); if (!els) continue; const a = pos.get(e.from); const b = pos.get(e.to); const ar = G.arrowOf(e); const geo = G.edgeGeometry(a, b, nodeRad.get(e.from), nodeRad.get(e.to), { curve: curve.get(e.id) || 0, arrow: ar.head });
        els.line.setAttribute('d', geo.d); els.hit.setAttribute('d', geo.d); if (els.label) { els.label.setAttribute('x', geo.mid.x); els.label.setAttribute('y', geo.mid.y - 4); } }
    };
    const neighbours = state.sel ? around : null; const topByCount = new Set([...vis.nodes].sort((x, y) => (y.count || 0) - (x.count || 0)).slice(0, 12).map((n) => n.id));
    for (const n of vis.nodes) {
      const p = pos.get(n.id); if (!p) continue; const sel = state.sel === n.id; const isMatch = vis.matches && vis.matches.has(n.id); const rad = nodeRad.get(n.id); const k = rad / 14;
      const showName = labels && (vis.nodes.length <= MAX_PLAIN_LABELS || n.center || sel || (neighbours && neighbours.has(n.id)) || isMatch || topByCount.has(n.id)) || sel || n.center;
      const g = svg('g', { class: `blast-node ${n.type}${n.fact === 'inferred' ? ' inferred' : ''}${n.role === 'connected' ? ' connected' : ''}${n.expanded_from ? ' expanded' : ''}${sel ? ' selected' : ''}${dimNode(n) ? ' dim' : ''}${isMatch ? ' match' : ''}`, transform: `translate(${p.x.toFixed(1)},${p.y.toFixed(1)})`,
        'data-node': n.id, tabindex: '0', role: 'button', 'aria-pressed': String(sel), 'aria-label': B.nodeLabel(n) + (n.expanded_from ? `, added by expanding ${n.expanded_from}` : '') });
      g.append(shape(n.type, 0, 0, k, 'blast-shape ' + n.type + (n.center ? ' center' : '')), icon(n.type, 0, 0, Math.max(0.5, k * 0.58)), svg('title', {}, `${n.type_label || n.type}: ${n.label}`));
      if (showName) g.append(svg('text', { x: 0, y: rad + 14, 'text-anchor': 'middle', class: 'blast-label' + (n.center ? ' blast-inc' : '') }, short(n.label, n.center ? 40 : 28)));
      let drag = null;
      g.addEventListener('pointerdown', (ev) => { if (ev.button !== 0) return; ev.stopPropagation(); drag = { x: ev.clientX, y: ev.clientY, ox: p.x, oy: p.y, moved: false }; g.setPointerCapture(ev.pointerId); });
      g.addEventListener('pointermove', (ev) => { if (!drag) return; const dx = ev.clientX - drag.x; const dy = ev.clientY - drag.y; if (!drag.moved && Math.hypot(dx, dy) < 4) return; drag.moved = true; p.x = drag.ox + dx / tf.k; p.y = drag.oy + dy / tf.k; pinned.set(n.id, { x: p.x, y: p.y }); g.setAttribute('transform', `translate(${p.x.toFixed(1)},${p.y.toFixed(1)})`); redrawEdgesOf(n.id); });
      g.addEventListener('pointerup', (ev) => { if (!drag) return; const moved = drag.moved; drag = null; try { g.releasePointerCapture(ev.pointerId); } catch { /* already released */ } if (!moved) { selEdge = ''; set({ sel: state.sel === n.id ? '' : n.id }); } });
      g.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); selEdge = ''; set({ sel: state.sel === n.id ? '' : n.id }, n.id); }
        else if (['ArrowRight', 'ArrowDown', 'ArrowLeft', 'ArrowUp'].includes(ev.key)) { ev.preventDefault(); const nx = B.neighbour(order, n.id, ['ArrowRight', 'ArrowDown'].includes(ev.key) ? 1 : -1); const el = nx && gNodes.querySelector(`[data-node="${CSS.escape(nx)}"]`); if (el) el.focus(); }
        else if (ev.key === 'Escape') { selEdge = ''; set({ sel: '' }); }
      });
      gNodes.append(g); nodeEls.set(n.id, g);
    }
    // background: drag pans, the wheel zooms about the pointer, a double click fits
    let pan = null;
    root.addEventListener('pointerdown', (ev) => { if (ev.target.closest && ev.target.closest('.blast-node,.blast-edge-hit')) return; pan = { x: ev.clientX, y: ev.clientY, tx: tf.tx, ty: tf.ty, moved: false }; root.setPointerCapture(ev.pointerId); svgBox.classList.add('panning'); });
    root.addEventListener('pointermove', (ev) => { if (!pan) return; const dx = ev.clientX - pan.x; const dy = ev.clientY - pan.y; if (Math.hypot(dx, dy) > 3) pan.moved = true; tf = { ...tf, tx: pan.tx + dx, ty: pan.ty + dy }; userMoved = true; applyTf(); });
    root.addEventListener('pointerup', (ev) => { if (!pan) return; const moved = pan.moved; pan = null; svgBox.classList.remove('panning'); try { root.releasePointerCapture(ev.pointerId); } catch { /* released */ } if (!moved && (state.sel || selEdge)) { selEdge = ''; set({ sel: '' }); } });
    root.addEventListener('wheel', (ev) => { ev.preventDefault(); const r = svgBox.getBoundingClientRect(); tf = G.zoomAt(tf, ev.deltaY < 0 ? 1.12 : 1 / 1.12, ev.clientX - r.left, ev.clientY - r.top); userMoved = true; applyTf(); }, { passive: false });
    root.addEventListener('dblclick', (ev) => { if (!(ev.target.closest && ev.target.closest('.blast-node'))) fitView(); });
    return root;
  }
  canvas.addEventListener('keydown', (ev) => { if (ev.target !== canvas) return; if (ev.key === '+' || ev.key === '=') zoomBy(1.25); else if (ev.key === '-') zoomBy(0.8); else if (ev.key === '0') fitView(); else if (ev.key === 'Escape') { selEdge = ''; set({ sel: '' }); } });
  window.addEventListener('resize', () => { if (out.isConnected && !userMoved) fitView(); });
  more.replaceChildren(hiddenPanel(d, ui));
  draw(); requestAnimationFrame(() => { if (out.isConnected) { fitView(); } });
  return out;
}

function summaryCard(d) {
  const s = d.summary; const c = d.center;
  return h('section', { class: 'panel blast-summary' }, h('h3', {}, c && c.type !== 'incident' ? `Blast radius around ${B.TYPE_SINGULAR[c.type]} ${c.label}` : 'Blast radius of this incident'), h('dl', { class: 'kv' },
    c && c.type !== 'incident' ? [h('dt', {}, 'Centred on'), h('dd', {}, `${B.TYPE_SINGULAR[c.type]} ${c.label}`, d.range ? muted('Alerts of incidents in the last ' + d.range + ' that name it.') : null)] : null,
    h('dt', {}, 'Confirmed by records'), h('dd', {}, B.countsText(s.confirmed), muted(c && c.type !== 'incident' ? 'Named by an alert or event that also names the chosen entity. "Affected" means an alert was raised on the host, not that it was compromised.' : 'Named by an alert or event of this incident. "Affected" means an alert was raised on the host, not that it was compromised.')),
    h('dt', {}, 'Inferred (not confirmed)'), h('dd', {}, B.inferredText(s.inferred)),
    h('dt', {}, 'Time range'), h('dd', {}, B.timeText(s.time_range)),
    h('dt', {}, 'Data sources used'), h('dd', {}, B.sourcesText(d.sources), d.sources.filter((x) => x.note).map((x) => muted(x.note)), d.hidden_nodes ? muted(`${d.hidden_nodes} further entities with the least evidence are not drawn.`) : null)));
}

function emptyState(d) {
  return h('section', { class: 'panel' }, empty(d.center === null ? 'No entity is centred: no stored record names the chosen one in this range.' : 'No entity is linked to this view by its records.', 'This is not evidence that nothing was affected: it means the stored records name no host, account, process or address.'), gaps(d));
}
function gaps(d) {
  const g = d.gaps; if (!g.length) return h('div', {});
  return h('section', { class: 'panel blast-gaps' }, h('h3', {}, 'What is not known, and what would show more'), h('ul', { class: 'plain' }, g.map((x) => h('li', {}, h('b', {}, x.field + ': '), x.text, ' ', h('span', { class: 'muted' }, x.needs)))));
}
function legend(d) {
  const types = (d.types || []).filter(([t]) => B.ICONS[t]); const sw = (cls, marker) => svg('svg', { width: 46, height: 12, 'aria-hidden': 'true', class: 'blast-sw' }, svg('line', { x1: 2, x2: marker ? 36 : 44, y1: 6, y2: 6, class: 'blast-edge ' + cls }), marker ? svg('path', { d: 'M36,2 L44,6 L36,10 Z', class: 'blast-arrow-key ' + marker }) : null);
  return h('details', { class: 'blast-legend' }, h('summary', {}, 'Legend'), h('div', { role: 'group', 'aria-label': 'Legend' },
    h('div', { class: 'blast-key-row' }, types.map(([t, l]) => h('span', { class: 'blast-key' }, svg('svg', { width: 22, height: 20, 'aria-hidden': 'true', class: 'blast-sw' }, shape(t, 11, 10, 0.62, 'blast-shape ' + t), icon(t, 11, 10, 0.4)), ' ', l))),
    h('div', { class: 'blast-key-row' }, h('span', { class: 'blast-key' }, sw('observed', 'observed'), ' Observed: a stored record states it'), h('span', { class: 'blast-key' }, sw('inferred', 'inferred'), ' Inferred: matched to the inventory (a hypothesis)'),
      h('span', { class: 'blast-key' }, sw('mapping', 'mapping'), ' Rule mapping to a technique (not proof of use)'), h('span', { class: 'blast-key' }, sw('observed', ''), ' No arrow: no direction in the evidence'), h('span', { class: 'blast-key' }, sw('observed', 'hollow'), ' Hollow arrow: direction worked out, not stated'),
      h('span', { class: 'blast-key' }, svg('svg', { width: 22, height: 20, 'aria-hidden': 'true', class: 'blast-sw' }, svg('circle', { cx: 11, cy: 10, r: 8, class: 'blast-shape host inferred' })), ' Dashed outline: inferred or connected system'))));
}
/** the outline icon of a type, centred at x, y; k scales it (1 = 14 px) */
function icon(type, x, y, k) { return svg('path', { d: B.ICONS[type] || '', class: 'blast-icon ' + type, transform: `translate(${x - 12 * k * 1.2},${y - 12 * k * 1.2}) scale(${k * 1.2})`, 'aria-hidden': 'true' }); }

/** one node shape centred at x, y. k scales it. */
function shape(type, x, y, k, cls, extra = {}) {
  const r = 14 * k;
  if (type === 'host') return svg('circle', { cx: x, cy: y, r, class: cls, ...extra });
  if (type === 'account') return svg('polygon', { points: `${x},${y - r - 2} ${x + r + 2},${y} ${x},${y + r + 2} ${x - r - 2},${y}`, class: cls, ...extra });
  if (type === 'process') return svg('rect', { x: x - r, y: y - r, width: 2 * r, height: 2 * r, rx: 4, class: cls, ...extra });
  if (type === 'address') return svg('rect', { x: x - r - 6, y: y - r + 4, width: 2 * r + 12, height: 2 * r - 8, rx: 9 * k, class: cls, ...extra });
  if (type === 'alert') return svg('polygon', { points: `${x - r},${y} ${x - r / 2},${y - r} ${x + r / 2},${y - r} ${x + r},${y} ${x + r / 2},${y + r} ${x - r / 2},${y + r}`, class: cls, ...extra });
  if (type === 'service') return svg('polygon', { points: `${x - r},${y + r * 0.8} ${x},${y - r} ${x + r},${y + r * 0.8}`, class: cls, ...extra });
  if (type === 'technique') { const q = r + 3; return svg('polygon', { points: `${x - q * 0.42},${y - q} ${x + q * 0.42},${y - q} ${x + q},${y - q * 0.42} ${x + q},${y + q * 0.42} ${x + q * 0.42},${y + q} ${x - q * 0.42},${y + q} ${x - q},${y + q * 0.42} ${x - q},${y - q * 0.42}`, class: cls, ...extra }); }
  return svg('circle', { cx: x, cy: y, r: r + 2, class: cls, ...extra });
}

function refs(list, solo) {
  if (!list || !list.length) return solo ? muted('No source record is attached (the entity is the incident itself).') : null;
  return h('ul', { class: 'plain small blast-refs' }, list.map((r) => h('li', {}, B.REF_KIND[r.kind] || r.kind, ' ', r.href ? h('a', { href: safe(r.href), class: 'mono' }, short(r.id, 40)) : h('span', { class: 'mono' }, short(r.id, 40)), r.ts ? h('span', { class: 'muted' }, ' · ' + when(r.ts)) : null)));
}
function detail(n, selectNode, selectEdge, expandNode, exp, ui) {
  const wrap = h('div', {}); const kind = n.fact === 'inferred' ? badge('b-medium', 'Inferred', 'A hypothesis from the inventory or a labelling, not confirmed') : badge('b-ok', 'Observed', 'Named by a stored record');
  wrap.append(h('h3', {}, n.label), h('div', { class: 'row', style: { gap: '6px', flexWrap: 'wrap' } }, badge('b-muted', n.type_label), n.role === 'affected' ? badge('b-high', 'Alert raised here') : n.role === 'connected' ? badge('b-medium', 'Connected system (inferred)', 'Matched to an address a record names. It does not show this system was reached.') : null, n.center ? badge('b-info', 'Centre of this view') : kind,
    n.severity ? badge('b-' + n.severity, n.severity) : null, n.expanded_from ? badge('b-muted', 'Added by expanding ' + n.expanded_from) : null));
  const rows = [['Type', n.type_label], ['Known as', n.confidence], ['First record', when(n.first)], ['Last record', when(n.last)], ['Records', String(n.count)]];
  if (n.alert) { rows.push(['Alert id', n.alert.id || 'not recorded']); rows.push(['Detection rule', n.alert.rule || 'not recorded']); if (n.alert.description) rows.push(['Description (as recorded)', n.alert.description]); if (n.level !== '') rows.push(['Alert level', String(n.level)]); }
  if (n.technique) { rows.push(['Technique', `${n.technique.id}${n.technique.name ? ' ' + n.technique.name : ''}`]); if (n.technique.tactics.length) rows.push(['Tactics', n.technique.tactics.join(', ')]); }
  if (n.os) rows.push(['Operating system', n.os]); if (n.ips.length) rows.push(['Inventory addresses', n.ips.join(', ')]); if (n.pids.length) rows.push(['Process ids seen', n.pids.join(', ')]); if (n.roles.length) rows.push(['Seen as', n.roles.join(', ')]);
  if (n.on_hosts.length) rows.push(['Seen on hosts', n.on_hosts.join(', ')]);
  wrap.append(h('dl', { class: 'kv' }, rows.flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)])));
  if (n.note) wrap.append(h('div', { class: 'notice', role: 'status' }, n.note));
  const ent = B.expandable(n); const eh = ent ? (ui && ui.entityHref ? ui.entityHref(ent) : `#/blast?etype=${encodeURIComponent(ent.type)}&eid=${encodeURIComponent(ent.id)}`) : '';
  wrap.append(h('p', { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } }, n.href ? h('a', { href: safe(n.href), class: 'btn' }, 'Open host page') : null, n.technique && n.technique.url ? h('a', { href: n.technique.url, class: 'btn', target: '_blank', rel: 'noopener noreferrer' }, 'MITRE ATT&CK page') : null,
    ent && !n.center ? h('button', { class: 'btn primary', type: 'button', disabled: exp && exp.done ? 'disabled' : null, title: 'Read the stored alerts that name this entity and add what they name to this graph', onclick: () => expandNode(ent, n.label) }, exp && exp.done ? 'Expanded' : 'Expand from this entity') : null,
    eh ? h('a', { href: safe(eh), class: 'btn', title: 'Draw a separate graph centred on this entity' }, 'Centre a new graph on it') : null));
  wrap.append(h('h4', {}, `Relationships (${n.relationships.length})`));
  wrap.append(n.relationships.length ? h('ul', { class: 'plain blast-rels' }, n.relationships.map((r) => h('li', {},
    h('div', {}, badge(r.kind === 'mitre' ? 'b-info' : r.fact === 'inferred' ? 'b-medium' : 'b-ok', r.kind === 'mitre' ? 'Rule mapping' : r.fact === 'inferred' ? 'Inferred' : 'Observed'), ' ', r.directed ? (r.outgoing ? 'This → ' : 'Into this ← ') : 'Linked: ', r.other ? h('button', { class: 'lnk', onclick: () => selectNode(r.other.id) }, `${B.TYPE_SINGULAR[r.other.type] || r.other.type} ${r.other.label}`) : '', ' ', h('span', { class: 'muted small' }, `(${r.label})`)),
    r.direction_basis ? muted((r.direction_inferred ? 'Direction worked out: ' : 'Direction: ') + r.direction_basis + '.') : r.directed ? null : muted('No direction: the records name both ends together.'),
    muted(`${r.count} record${r.count === 1 ? '' : 's'} · ${when(r.first)}${r.first !== r.last ? ' to ' + when(r.last) : ''}`), h('button', { class: 'lnk', onclick: () => selectEdge(r.edge), 'aria-label': 'Show details of this relationship' }, 'Relationship details'), refs(r.refs)))) : muted('No relationship passes the current filter.'));
  wrap.append(h('h4', {}, 'Source records (provenance)'), refs(n.refs, true));
  return wrap;
}
function edgeView(e, selectNode) {
  const wrap = h('div', {}); wrap.append(h('h3', {}, `${e.from.label} → ${e.to.label}`), h('div', { class: 'row', style: { gap: '6px', flexWrap: 'wrap' } }, badge(e.style === 'mapping' ? 'b-info' : e.fact === 'inferred' ? 'b-medium' : 'b-ok', e.style === 'mapping' ? 'Rule mapping' : e.fact === 'inferred' ? 'Inferred' : 'Observed'), badge('b-muted', e.label),
    e.expanded_from ? badge('b-muted', 'Added by expanding ' + e.expanded_from) : null));
  wrap.append(h('dl', { class: 'kv' }, [['From', h('button', { class: 'lnk', onclick: () => selectNode(e.from.id) }, `${e.from.type}: ${e.from.label}`)], ['To', h('button', { class: 'lnk', onclick: () => selectNode(e.to.id) }, `${e.to.type}: ${e.to.label}`)], ['How it is known', e.how], ['Direction', e.direction], ['Records', String(e.count)], ['First record', e.first], ['Last record', e.last]].flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)])));
  wrap.append(h('h4', {}, 'Source records (provenance)'), refs(e.refs, true)); return wrap;
}
function tableOf(d, vis, selectNode) {
  const rows = B.tableRows(d, vis);
  return rows.length ? table([{ label: 'From', key: 'from' }, { label: 'Relationship', key: 'relation' }, { label: 'To', key: 'to' }, { label: 'Basis', render: (r) => badge(r.fact === 'Inferred' ? 'b-medium' : 'b-ok', r.fact) }, { label: 'Records', key: 'records' }, { label: 'Time', key: 'when' },
    { label: '', render: (r) => h('button', { class: 'lnk', onclick: () => selectNode(r.nodeFrom), 'aria-label': 'Show details of ' + r.from }, 'Details') }], rows) : empty('No relationship passes the current filter.');
}

/** the graph is limited so it stays readable; what is not drawn is listed here, never dropped silently, and "Show more" raises the limit */
function hiddenPanel(d, ui) {
  if (!d.hidden_nodes) return h('div', {});
  const next = Math.min(d.limit_max, d.limit + 40);
  const by = {}; for (const x of d.hidden) by[x.type_label] = (by[x.type_label] || 0) + 1;
  return h('section', { class: 'panel blast-hidden', 'aria-label': 'Entities not drawn' }, h('h3', {}, `${d.hidden_nodes} more entit${d.hidden_nodes === 1 ? 'y is' : 'ies are'} not drawn`),
    muted(`The graph shows the ${d.limit} entities with the most records (every affected host is always drawn). Not drawn, by type: ${Object.entries(by).map(([k, n]) => `${k.toLowerCase()} ${n}`).join('; ')}. The summary above counts every entity, drawn or not.`),
    d.limit < d.limit_max && ui && ui.setF ? h('p', {}, h('button', { class: 'primary', onclick: () => ui.setF({ bl: String(next) }) }, `Show ${Math.min(40, d.hidden_nodes)} more (limit ${next})`)) : muted(d.limit >= d.limit_max ? 'The maximum number of entities is already drawn; the rest are listed below.' : ''),
    h('details', {}, h('summary', {}, 'List the entities that are not drawn'), table([{ label: 'Type', key: 'type_label' }, { label: 'Entity', key: 'label' }, { label: 'Basis', render: (x) => badge(x.fact === 'inferred' ? 'b-medium' : 'b-ok', x.fact === 'inferred' ? 'Inferred' : 'Observed') }, { label: 'Records', key: 'count' }, { label: 'Last record', render: (x) => when(x.last) }], d.hidden)));
}
/** an incident whose newest record is old may describe a situation that has changed: say so, never hide it */
function staleNotice(d, c) {
  const last = d.summary.time_range && d.summary.time_range.last; const gen = d.header && d.header.generated; if (!last || !gen) return null;
  const hours = (Date.parse(gen) - Date.parse(last)) / 3600000; if (!(hours > 24)) return null;
  return h('div', { class: 'notice', role: 'status' }, `The newest record in this view is ${hours >= 48 ? Math.round(hours / 24) + ' days' : Math.round(hours) + ' hours'} old (${when(last)}). Hosts, accounts and addresses may have changed since; nothing newer has been recorded for this incident.`);
}

/** which kinds of entity KAVACH can show and which it has no telemetry for: stated, never filled with invented nodes */
function coverageCard(d) {
  if (!d.coverage || !d.coverage.length) return h('div', {});
  const tone = { collected: 'b-ok', partial: 'b-medium', 'not collected': 'b-muted' };
  return h('section', { class: 'panel blast-coverage' }, h('h3', {}, 'Data coverage: what this view can and cannot show'), muted('An entity type with no telemetry is not drawn and not guessed. "Partial" means it appears only when records name it.'),
    table([{ label: 'Entity type', key: 'type' }, { label: 'Status', render: (x) => badge(tone[x.state] || 'b-muted', x.state) }, { label: 'What it comes from, or what would be needed', key: 'note' }], d.coverage));
}

export { shape, icon };
