// Blast radius graph: the geometry that needs no DOM (tested in frontend/test/blastgraph.test.cjs). A deterministic network layout (the same data always gives the same picture),
// edge geometry with arrowheads, fit and zoom, merging of an expansion, and the numbers behind the type filters. Nothing here decides what is shown as evidence: that is the API's data.
import { TYPE_ORDER } from './blast.js';

// ------------------------------------------------------------------ deterministic layout
/** FNV-1a: the same id always gives the same number, so the same graph is always drawn the same way */
export function hash(str) { let h = 0x811c9dc5; for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 0x01000193); } return h >>> 0; }
/** the size of a node: more records name it, the bigger it is (bounded), the centre is biggest */
export const radius = (n) => (n.center ? 26 : Math.min(22, 12 + Math.log2((n.count || 1) + 1) * 2.2));

/** -> { pos: Map(id -> {x, y}), width, height, bounds: {minX, minY, maxX, maxY} }. The centre (or the first node) is pinned at the middle. `pinned` keeps positions a person dragged. */
export function forceLayout(nodes, edges, { pinned = new Map(), iterations = 0 } = {}) {
  const n = nodes.length; const pos = new Map(); if (!n) return { pos, width: 0, height: 0, bounds: { minX: 0, minY: 0, maxX: 0, maxY: 0 } };
  const idx = new Map(nodes.map((x, i) => [x.id, i])); const R = nodes.map(radius); const centre = nodes.findIndex((x) => x.center);
  const x = new Float64Array(n); const y = new Float64Array(n); const fx = new Float64Array(n); const fy = new Float64Array(n);
  const ring = (t) => 150 + (TYPE_ORDER[t] || 4) * 38;
  nodes.forEach((nd, i) => { const a = (hash(nd.id) / 4294967296) * Math.PI * 2; const r = i === centre ? 0 : ring(nd.type) + (hash(nd.id + '#') % 60); x[i] = Math.cos(a) * r; y[i] = Math.sin(a) * r; });
  const links = edges.map((e) => [idx.get(e.from), idx.get(e.to)]).filter(([a, b]) => a !== undefined && b !== undefined && a !== b);
  const iters = iterations || Math.max(120, Math.min(320, Math.round(70000 / Math.max(1, n))));
  const fixed = (i) => i === centre || pinned.has(nodes[i].id);
  for (const [id, p] of pinned) { const i = idx.get(id); if (i !== undefined) { x[i] = p.x; y[i] = p.y; } }
  if (centre >= 0 && !pinned.has(nodes[centre].id)) { x[centre] = 0; y[centre] = 0; }
  const rest = (a, b) => 70 + R[a] + R[b] + Math.min(60, 8 * Math.sqrt(Math.max(1, deg[a] + deg[b])));
  const deg = new Int32Array(n); for (const [a, b] of links) { deg[a]++; deg[b]++; }
  let temp = 40;
  for (let it = 0; it < iters; it++) {
    fx.fill(0); fy.fill(0);
    for (let i = 0; i < n; i++) for (let j = i + 1; j < n; j++) {
      let dx = x[i] - x[j]; let dy = y[i] - y[j]; let d2 = dx * dx + dy * dy;
      if (d2 > 160000) continue;                                                     // too far to matter
      if (d2 < 1) { dx = (hash(nodes[i].id + nodes[j].id) % 7) - 3 || 1; dy = (hash(nodes[j].id) % 7) - 3 || 1; d2 = dx * dx + dy * dy; }
      const d = Math.sqrt(d2); const minD = R[i] + R[j] + 22; const f = (5200 / d2) + (d < minD ? (minD - d) * 0.9 : 0);
      fx[i] += (dx / d) * f; fy[i] += (dy / d) * f; fx[j] -= (dx / d) * f; fy[j] -= (dy / d) * f;
    }
    for (const [a, b] of links) {
      const dx = x[b] - x[a]; const dy = y[b] - y[a]; const d = Math.sqrt(dx * dx + dy * dy) || 1; const f = (d - rest(a, b)) * 0.045;
      fx[a] += (dx / d) * f; fy[a] += (dy / d) * f; fx[b] -= (dx / d) * f; fy[b] -= (dy / d) * f;
    }
    for (let i = 0; i < n; i++) { fx[i] -= x[i] * 0.004; fy[i] -= y[i] * 0.004; }          // a weak pull to the middle keeps unlinked nodes from drifting away
    for (let i = 0; i < n; i++) {
      if (fixed(i)) continue; const m = Math.sqrt(fx[i] * fx[i] + fy[i] * fy[i]) || 1; const s = Math.min(m, temp) / m; x[i] += fx[i] * s; y[i] += fy[i] * s;
    }
    temp = Math.max(1.5, temp * 0.985);
  }
  let minX = Infinity; let minY = Infinity; let maxX = -Infinity; let maxY = -Infinity;
  nodes.forEach((nd, i) => { pos.set(nd.id, { x: x[i], y: y[i] }); minX = Math.min(minX, x[i] - R[i]); maxX = Math.max(maxX, x[i] + R[i]); minY = Math.min(minY, y[i] - R[i]); maxY = Math.max(maxY, y[i] + R[i]); });
  return { pos, width: maxX - minX, height: maxY - minY, bounds: { minX, minY, maxX, maxY } };
}

// ------------------------------------------------------------------ edges
export const EDGE_WORD = { alerted_on: 'alerted on', account: 'account', process: 'runs', spawned: 'started', run_by: 'run by', connection: 'connects', named_in_record: 'named in record', service: 'port', inventory_match: 'inventory match', contains: 'contains', names: 'raised on', mitre: 'mapped to' };
export const edgeWord = (e) => EDGE_WORD[e.kind] || String(e.label || e.kind || '').toLowerCase();
/** the style class of an edge: how its relationship is known. A rule mapping to a technique has its own look; it labels a detection, it is not behaviour. */
export const edgeStyle = (e) => (e.kind === 'mitre' ? 'mapping' : e.fact === 'inferred' ? 'inferred' : 'observed');
/** an arrowhead only where the evidence gives a direction. `hollow` = the direction was worked out (from the host's own inventory address), not stated. */
export const arrowOf = (e) => (e.directed ? { head: true, hollow: !!e.direction_inferred } : { head: false, hollow: false });

/** -> { d, mid: {x, y}, angle } the path from a to b, cut at the node outlines (so an arrowhead touches the node), curved when several relationships join the same two nodes */
export function edgeGeometry(a, b, ra, rb, { curve = 0, arrow = false } = {}) {
  const dx = b.x - a.x; const dy = b.y - a.y; const len = Math.sqrt(dx * dx + dy * dy) || 1; const ux = dx / len; const uy = dy / len; const gap = arrow ? 3 : 0;
  const sx = a.x + ux * (ra + 1); const sy = a.y + uy * (ra + 1); const ex = b.x - ux * (rb + 1 + gap); const ey = b.y - uy * (rb + 1 + gap);
  if (!curve) return { d: `M${r(sx)},${r(sy)} L${r(ex)},${r(ey)}`, mid: { x: (sx + ex) / 2, y: (sy + ey) / 2 }, angle: Math.atan2(uy, ux) };
  const cx = (sx + ex) / 2 - uy * curve * 22; const cy = (sy + ey) / 2 + ux * curve * 22;
  return { d: `M${r(sx)},${r(sy)} Q${r(cx)},${r(cy)} ${r(ex)},${r(ey)}`, mid: { x: (sx + ex) / 4 + cx / 2, y: (sy + ey) / 4 + cy / 2 }, angle: Math.atan2(ey - cy, ex - cx) };
}
const r = (v) => Math.round(v * 10) / 10;
/** the offset index of each edge among the edges that join the same two nodes (0 = straight, then alternating sides) */
export function curveIndex(edges) {
  const groups = new Map(); const out = new Map();
  for (const e of edges) { const k = [e.from, e.to].sort().join('|'); (groups.get(k) || groups.set(k, []).get(k)).push(e); }
  for (const list of groups.values()) list.forEach((e, i) => out.set(e.id, list.length === 1 ? 0 : i - (list.length - 1) / 2));
  return out;
}

// ------------------------------------------------------------------ view transform
export const ZOOM = { min: 0.15, max: 3.5 };
const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v));
/** the transform that shows `bounds` inside a w x h canvas with a margin */
export function fit(bounds, w, h, pad = 48) {
  const inset = typeof pad === 'number' ? { top: pad, right: pad, bottom: pad, left: pad } : { top: 48, right: 48, bottom: 48, left: 48, ...pad };         // the controls drawn over the canvas take room: the graph is fitted into what is left
  const aw = Math.max(80, w - inset.left - inset.right); const ah = Math.max(80, h - inset.top - inset.bottom);
  const bw = Math.max(1, bounds.maxX - bounds.minX); const bh = Math.max(1, bounds.maxY - bounds.minY); const k = clamp(Math.min(aw / bw, ah / bh), ZOOM.min, 1.4);
  return { k, tx: inset.left + (aw - bw * k) / 2 - bounds.minX * k, ty: inset.top + (ah - bh * k) / 2 - bounds.minY * k };
}
/** zoom by `factor` keeping the point (cx, cy) of the canvas where it is */
export function zoomAt(tf, factor, cx, cy) { const k = clamp(tf.k * factor, ZOOM.min, ZOOM.max); const f = k / tf.k; return { k, tx: cx - (cx - tf.tx) * f, ty: cy - (cy - tf.ty) * f }; }
/** centre the canvas on a graph point at the current zoom */
export const centreOn = (tf, p, w, h) => ({ k: tf.k, tx: w / 2 - p.x * tf.k, ty: h / 2 - p.y * tf.k });
export const toGraph = (tf, sx, sy) => ({ x: (sx - tf.tx) / tf.k, y: (sy - tf.ty) / tf.k });

// ------------------------------------------------------------------ type filters with counts
/** one chip per type: how many the records name (total), how many are drawn, how many pass the filters. `on` = the type is switched on. */
export function typeChips(data, vis, state, types) {
  const labels = new Map((data.types || []).map(([t, l]) => [t, l]));
  return types.filter((t) => t !== 'incident' || (data.nodes || []).some((n) => n.type === 'incident' && !n.center)).map((t) => {
    const total = (data.type_totals && data.type_totals[t] != null) ? data.type_totals[t] : data.nodes.filter((n) => n.type === t && !n.center).length;
    const drawn = data.nodes.filter((n) => n.type === t && !n.center).length; const shown = vis.nodes.filter((n) => n.type === t && !n.center).length;
    return { type: t, label: labels.get(t) || t, total, drawn, shown, hidden: Math.max(0, total - drawn), on: state.types.includes(t) };
  }).filter((c) => c.total > 0 || c.on);
}

// ------------------------------------------------------------------ expansion
/** merges what an entity view returned into the graph on screen. Nodes and edges are matched by id; nothing is invented: every added node and edge comes from that answer. */
export function mergeGraph(base, extra, from) {
  const nodes = new Map(base.nodes.map((n) => [n.id, n])); const edges = new Map(base.edges.map((e) => [e.id, e])); const addedNodes = []; const addedEdges = [];
  // the incident this view is centred on comes back from an entity view as an ordinary incident node: it is the SAME incident, so it maps onto the centre instead of being drawn twice
  const centre = base.nodes.find((n) => n.center && n.type === 'incident'); const alias = new Map();
  if (centre) for (const n of extra.nodes || []) if (n.type === 'incident' && n.incident_id && n.incident_id === centre.label) alias.set(n.id, centre.id);
  const idOf = (id) => alias.get(id) || id;
  for (const n of extra.nodes || []) {
    if (alias.has(n.id)) continue;
    const have = nodes.get(n.id);
    if (!have) { const copy = { ...n, center: false, expanded_from: from }; nodes.set(n.id, copy); addedNodes.push(copy.id); continue; }
    const refs = [...(have.refs || [])]; for (const rf of n.refs || []) if (refs.length < 6 && !refs.some((x) => x.kind === rf.kind && x.id === rf.id)) refs.push(rf);
    nodes.set(n.id, { ...have, refs, first: !have.first || (n.first && n.first < have.first) ? n.first || have.first : have.first, last: !have.last || (n.last && n.last > have.last) ? n.last || have.last : have.last, count: Math.max(have.count || 0, n.count || 0) });
  }
  for (const e of extra.edges || []) {
    const from_ = idOf(e.from); const to_ = idOf(e.to); if (!nodes.has(from_) || !nodes.has(to_)) continue; const id = `${from_}>${to_}:${e.kind}`;
    if (!edges.has(id)) { edges.set(id, { ...e, id, from: from_, to: to_, expanded_from: from }); addedEdges.push(id); }
  }
  return { data: { ...base, nodes: [...nodes.values()], edges: [...edges.values()] }, added: { nodes: addedNodes, edges: addedEdges } };
}
/** the base graph plus every expansion still on, in order */
export const applyExpansions = (base, expansions) => expansions.reduce((acc, x) => mergeGraph(acc, x.data, x.entity.label).data, base);
export const expansionLabel = (x) => `${x.entity.type} ${x.entity.label}`;

// ------------------------------------------------------------------ what the detail panel shows for one edge
const stamp = (iso) => (iso ? String(iso).replace('T', ' ').replace(/\.\d+Z?$/, '').replace('Z', '') + ' UTC' : 'not recorded');
export function edgeDetail(data, id) {
  const e = data.edges.find((x) => x.id === id); if (!e) return null; const by = new Map(data.nodes.map((n) => [n.id, n]));
  const a = by.get(e.from); const b = by.get(e.to); if (!a || !b) return null;
  const direction = !e.directed ? 'No direction: the records name both ends together; they do not say which acted on which.'
    : e.kind === 'connection' ? `Directed ${e.direction || ''} (${e.direction_basis || 'basis not recorded'}).` : e.kind === 'mitre' ? 'From the alert to the technique its rule is labelled with.' : `From ${a.label} to ${b.label} by the nature of the relationship.`;
  const how = e.kind === 'mitre' ? `Detection rule mapping (${e.mapping_confidence || 'confidence not rated'}): ${e.basis || 'the rule carries this technique'}. A rule match is not proof the technique was used.`
    : e.fact === 'inferred' ? 'Inferred: worked out from the asset inventory. A hypothesis, not confirmed impact.' : `Observed: ${e.count} stored record${e.count === 1 ? '' : 's'} state${e.count === 1 ? 's' : ''} it.`;
  return { id: e.id, from: { id: a.id, type: a.type_label || a.type, label: a.label }, to: { id: b.id, type: b.type_label || b.type, label: b.label }, kind: e.kind, label: e.label, fact: e.fact, style: edgeStyle(e), directed: !!e.directed, direction, direction_inferred: !!e.direction_inferred,
    how, count: e.count, first: stamp(e.first), last: stamp(e.last), refs: e.refs || [], expanded_from: e.expanded_from || '' };
}
