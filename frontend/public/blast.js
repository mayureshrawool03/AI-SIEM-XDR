// Blast radius panel (incident investigation, section "Blast radius"): the logic that needs no DOM. The data comes from GET /api/incident/:id/blast, which builds it from the incident's own
// records (backend/api/src/incident/blast.js). Here: filtering, search, a deterministic layout, the summary sentence and the table that stands in for the picture. Tested in frontend/test/blast.test.cjs.
//   observed = a stored alert or event of the incident states it (solid).  inferred = matched through the asset inventory (dashed): a hypothesis, never confirmed impact.

export const TYPES = [['incident', 'Incidents'], ['alert', 'Alerts'], ['host', 'Hosts'], ['account', 'Accounts'], ['process', 'Processes'], ['address', 'Network addresses'], ['service', 'Services / ports'], ['technique', 'ATT&CK techniques']];
export const TYPE_IDS = TYPES.map((t) => t[0]);
/** the types a view can contain: the incident view has no incident/alert nodes to filter */
export const INCIDENT_VIEW_TYPES = ['alert', 'host', 'account', 'process', 'address', 'service', 'technique'];
export const typesOf = (data) => ((data && data.types) || TYPES).map((t) => t[0]).filter((t) => TYPE_IDS.includes(t));
export const FACTS = [['', 'Observed and inferred'], ['observed', 'Observed only'], ['inferred', 'Inferred only']];
export const TYPE_ORDER = { incident: 1, alert: 2, host: 3, account: 4, process: 5, address: 6, service: 7, technique: 8 };
export const TYPE_SINGULAR = { incident: 'incident', alert: 'alert', host: 'host', account: 'account', process: 'process', address: 'network address', service: 'service or port', technique: 'ATT&CK technique' };
export const FACT_WORD = { observed: 'Observed', inferred: 'Inferred' };
export const ID = /^[A-Za-z0-9._:\-/@ |]{1,200}$/;

/** the view state: unknown values are dropped, so an edited address can only select what exists */
export function stateOf(f = {}, allowed = TYPE_IDS) { return { ...baseState(f, allowed), lay: f.blay === 'columns' ? 'columns' : 'network' }; }
function baseState(f = {}, allowed = TYPE_IDS) {
  const types = String(f.bt || '').split(',').filter((t) => allowed.includes(t));
  const pct = (v, d) => { const n = Number(v); return Number.isFinite(n) && n >= 0 && n <= 100 ? Math.round(n) : d; };
  return { all: allowed.slice(), types: types.length ? types : allowed.slice(), fact: ['observed', 'inferred'].includes(f.bf) ? f.bf : '', rel: String(f.bk || '').replace(/[^a-z_]/g, '').slice(0, 30), from: pct(f.bfrom, 0), to: pct(f.bto, 100), q: String(f.bq || '').slice(0, 80), sel: ID.test(String(f.bn || '')) ? String(f.bn) : '' };
}
export const DEFAULT_STATE = stateOf({});
/** the address parameters of a state (only what differs from the default) */
export function paramsOf(s) {
  const o = {}; if (s.types.length !== (s.all || TYPE_IDS).length) o.bt = s.types.join(','); if (s.fact) o.bf = s.fact; if (s.rel) o.bk = s.rel; if (s.from > 0) o.bfrom = s.from; if (s.to < 100) o.bto = s.to; if (s.q) o.bq = s.q; if (s.sel) o.bn = s.sel; if (s.lay === 'columns') o.blay = 'columns'; return o;
}
export const isDefault = (s) => Object.keys(paramsOf({ ...s, sel: '' })).length === 0;

const ms = (iso) => { const t = Date.parse(iso); return Number.isFinite(t) ? t : null; };
/** the slider (0-100) -> a time inside the span of the evidence, or null when the data has no times */
export function windowOf(range, s) {
  if (!range || !range.first || !range.last) return null; const a = ms(range.first); const b = ms(range.last); if (a === null || b === null) return null;
  const span = Math.max(0, b - a); return { from: a + (span * s.from) / 100, to: a + (span * s.to) / 100, first: a, last: b, full: s.from === 0 && s.to === 100 };
}

/** what is shown for a state: nodes and edges that pass every filter. The incident node always stays. An edge needs both ends. */
export function visible(data, s) {
  const win = windowOf(data.summary && data.summary.time_range, s); const q = s.q.trim().toLowerCase();
  const inWindow = (x) => { if (!win || win.full || (!x.first && !x.last)) return true; const a = ms(x.first); const b = ms(x.last); return (b === null || b >= win.from) && (a === null || a <= win.to); };
  const nodes = data.nodes.filter((n) => n.center || (s.types.includes(n.type) && inWindow(n) && (!s.fact || n.fact === s.fact || nodeTouchesFact(data, n, s.fact))));
  const ids = new Set(nodes.map((n) => n.id));
  const edges = data.edges.filter((e) => ids.has(e.from) && ids.has(e.to) && (!s.fact || e.fact === s.fact) && (!s.rel || e.kind === s.rel) && inWindow(e));
  const linked = new Set(); for (const e of edges) { linked.add(e.from); linked.add(e.to); }
  // with an edge filter on, a node that no remaining edge reaches is dropped too (the incident stays)
  const filteredByEdge = !!(s.fact || s.rel);
  const shown = filteredByEdge ? nodes.filter((n) => n.center || linked.has(n.id)) : nodes;
  const matches = q ? new Set(shown.filter((n) => hay(n).includes(q)).map((n) => n.id)) : null;
  return { nodes: shown, edges: edges.filter((e) => shown.some((n) => n.id === e.from) && shown.some((n) => n.id === e.to)), matches, window: win, hiddenByFilter: data.nodes.length - shown.length };
}
const nodeTouchesFact = (data, n, fact) => data.edges.some((e) => e.fact === fact && (e.from === n.id || e.to === n.id));
const hay = (n) => `${n.label} ${n.type} ${TYPE_SINGULAR[n.type] || ''} ${n.role || ''} ${(n.pids || []).join(' ')} ${n.technique_id || ''} ${n.rule_id || ''} ${(n.tactics || []).join(' ')}`.toLowerCase();

/** deterministic columns by type; inside a column, ordered by the first affected host they hang from, then by name. Returns { pos: Map(id -> {x, y}), width, height }. */
export function layout(nodes, edges, { width = 1040, rowH = 60, top = 30 } = {}) {
  const centres = nodes.filter((n) => n.center); const others = nodes.filter((n) => !n.center);
  const cols = Object.entries(TYPE_ORDER).sort((a, b) => a[1] - b[1]).map(([t]) => t).filter((t) => others.some((n) => n.type === t));
  const hostIdx = new Map(nodes.filter((n) => n.type === 'host').sort((a, b) => a.label.localeCompare(b.label)).map((n, i) => [n.id, i]));
  const anchor = (n) => { if (n.type === 'host') return hostIdx.get(n.id); const best = edges.filter((e) => e.from === n.id || e.to === n.id).map((e) => hostIdx.get(e.from === n.id ? e.to : e.from)).filter((v) => v !== undefined); return best.length ? Math.min(...best) : 999; };
  const pos = new Map(); const gap = cols.length > 0 ? (width - 160) / cols.length : 0; let maxRows = 1;
  centres.forEach((n) => pos.set(n.id, { x: 80, y: 0, col: 0, row: 0 }));
  cols.forEach((t, ci0) => {
    const ci = ci0 + 1; const list = others.filter((n) => n.type === t).sort((a, b) => (anchor(a) - anchor(b)) || a.label.localeCompare(b.label)); maxRows = Math.max(maxRows, list.length);
    list.forEach((n, i) => pos.set(n.id, { x: 80 + ci * gap, y: top + i * rowH + rowH / 2, col: ci, row: i }));
  });
  const height = top * 2 + maxRows * rowH;
  for (const [id, p] of pos) if (nodes.find((n) => n.id === id).center) p.y = height / 2;                      // the centre sits in the middle of its column
  return { pos, width, height, columns: cols };
}

/** keyboard order of the nodes in the picture: column by column, top to bottom */
export function tabOrder(nodes, pos) { return nodes.filter((n) => pos.has(n.id)).sort((a, b) => (pos.get(a.id).col - pos.get(b.id).col) || (pos.get(a.id).row - pos.get(b.id).row)).map((n) => n.id); }
export function neighbour(order, id, step) { if (!order.length) return ''; const i = order.indexOf(id); return order[i < 0 ? 0 : (i + step + order.length) % order.length]; }

// ------------------------------------------------------------------ words
const plural = (n, one, many) => `${n} ${n === 1 ? one : many || one + 's'}`;
const NAMES = { incident: ['incident', 'incidents'], technique: ['ATT&CK technique', 'ATT&CK techniques'], alert: ['alert', 'alerts'], host: ['affected host', 'affected hosts'], account: ['account', 'accounts'], process: ['process', 'processes'], address: ['network address', 'network addresses'], service: ['service or port', 'services or ports'] };
/** "2 affected hosts, 3 accounts, ..." from the confirmed counts; zero parts are left out; nothing at all reads "none" */
export function countsText(c) { const parts = Object.keys(NAMES).filter((t) => c[t] > 0).map((t) => plural(c[t], ...NAMES[t])); return parts.length ? parts.join(', ') : 'none'; }
export function inferredText(c) { return c.host ? plural(c.host, 'connected system (inferred from the inventory)', 'connected systems (inferred from the inventory)') : 'none'; }
const stamp = (iso) => (iso ? String(iso).replace('T', ' ').replace(/\.\d+Z?$/, '').replace('Z', '') + ' UTC' : 'not recorded');
export const timeText = (r) => (r && r.first ? (r.first === r.last ? stamp(r.first) : `${stamp(r.first)} to ${stamp(r.last)}`) : 'no record carries a time');
export const sourcesText = (sources) => (sources || []).filter((s) => s.state === 'used').map((s) => `${s.label} (${s.count})`).join('; ') || 'none had data';

const refHref = (r) => (r.kind === 'alert' ? `#/open?panel=alert&id=${encodeURIComponent(r.id)}` : r.kind === 'event' ? `#/event?index=events&id=${encodeURIComponent(r.id)}` : r.kind === 'inventory' ? `#/assets?asset=${encodeURIComponent(r.id)}` : '');
export const REF_KIND = { alert: 'Alert', event: 'Event', inventory: 'Asset inventory' };

/** everything the detail panel shows for one node: facts from the node, its relationships from the edges, and the records that state them. Nothing is added that the data does not hold. */
export function detailOf(data, id) {
  const n = data.nodes.find((x) => x.id === id); if (!n) return null; const by = new Map(data.nodes.map((x) => [x.id, x]));
  const rels = data.edges.filter((e) => e.from === id || e.to === id).map((e) => { const other = by.get(e.from === id ? e.to : e.from); return { edge: e.id, kind: e.kind, label: e.label, fact: e.fact, directed: !!e.directed, direction_inferred: !!e.direction_inferred, direction: e.direction || '', direction_basis: e.direction_basis || '', other: other ? { id: other.id, label: other.label, type: other.type } : null, outgoing: e.from === id, first: e.first, last: e.last, count: e.count, refs: e.refs.map((r) => ({ ...r, href: refHref(r) })) }; });
  const fact = n.center ? 'observed' : n.fact;
  const confidence = n.center ? 'The entity this view is centred on.' : n.type === 'technique' ? `Rule mapping (${n.mapping_confidence || 'confidence not rated'}): ${n.mapping_why || 'an alert record carries this technique.'} It labels the detection; it does not show the technique was used.` : fact === 'observed' ? `Recorded: ${plural(n.count, 'stored record names', 'stored records name')} it.` : 'Inferred, not confirmed: it is a hypothesis from matching an address to the asset inventory. It does not show that this system was reached or affected.';
  return { id: n.id, type: n.type, type_label: n.type_label || TYPE_SINGULAR[n.type], label: n.label, role: n.role || '', fact, first: n.first, last: n.last, count: n.count, confidence, note: n.note || '', on_hosts: n.on_hosts || [], pids: n.pids || [], ips: n.ips || [], os: n.os || '', roles: n.roles || [],
    entity: n.entity || null, center: !!n.center, severity: n.severity || '', level: n.level == null ? '' : n.level, incident_id: n.incident_id || '', refs: (n.refs || []).map((r) => ({ ...r, href: refHref(r) })), relationships: rels, href: n.type === 'host' && n.asset_id ? `#/assets?asset=${encodeURIComponent(n.asset_id)}` : '',
    technique: n.type === 'technique' ? { id: n.technique_id || '', name: n.technique_name || '', tactics: n.tactics || [], url: /^https:\/\/attack\.mitre\.org\/techniques\/T\d{4}(\/\d{3})?\/$/.test(n.url || '') ? n.url : '' } : null,
    alert: n.type === 'alert' ? { id: n.alert_id || '', rule: n.rule_id || '', description: n.description || '' } : null, expanded_from: n.expanded_from || '' };
}

/** the table that carries the same information as the picture: one row per visible relationship, then the nodes that have none */
export function tableRows(data, vis) {
  const by = new Map(data.nodes.map((n) => [n.id, n])); const rows = [];
  for (const e of vis.edges) { const a = by.get(e.from); const b = by.get(e.to); rows.push({ from: `${a.type_label || a.type}: ${a.label}`, relation: e.label, to: `${b.type_label || b.type}: ${b.label}`, fact: FACT_WORD[e.fact], when: e.first === e.last ? stamp(e.first) : `${stamp(e.first)} to ${stamp(e.last)}`, records: e.count, nodeFrom: a.id, nodeTo: b.id }); }
  const used = new Set(vis.edges.flatMap((e) => [e.from, e.to]));
  for (const n of vis.nodes) if (n.type !== 'incident' && !used.has(n.id)) rows.push({ from: `${n.type_label || n.type}: ${n.label}`, relation: '(no relationship in the current filter)', to: '', fact: FACT_WORD[n.fact] || '', when: n.first === n.last ? stamp(n.first) : `${stamp(n.first)} to ${stamp(n.last)}`, records: n.count, nodeFrom: n.id, nodeTo: '' });
  return rows;
}
/** the aria-label of a node: type, name, role and how it is known */
export const nodeLabel = (n) => (n.center ? `Centre of this view: ${n.type_label || TYPE_SINGULAR[n.type]} ${n.label}` : `${n.type_label || TYPE_SINGULAR[n.type]} ${n.label}${n.role === 'affected' ? ', affected host' : n.role === 'connected' ? ', connected system' : ''}, ${n.fact === 'inferred' ? 'inferred, not confirmed' : 'observed'}, ${plural(n.count, 'record')}`);

// ------------------------------------------------------------------ icons and categories
/** one outline icon per entity type (24 x 24 paths, drawn inside the node). Shape, icon and colour all say the type: colour is never the only cue. */
export const ICONS = {
  incident: 'M12 3 L22 20 H2 Z M12 10 V14 M12 17 H12.01',
  alert: 'M6 17 H18 L16 14 V10 A4 4 0 0 0 8 10 V14 Z M10 20 H14',
  host: 'M3 5 H21 V10 H3 Z M3 14 H21 V19 H3 Z M6.5 7.5 H7 M6.5 16.5 H7',
  account: 'M12 12 A4 4 0 1 0 12 4 A4 4 0 0 0 12 12 Z M4 21 C4 17 7.6 14 12 14 C16.4 14 20 17 20 21',
  process: 'M7 7 H17 V17 H7 Z M9 3 V7 M15 3 V7 M9 17 V21 M15 17 V21 M3 9 H7 M3 15 H7 M17 9 H21 M17 15 H21',
  address: 'M12 3 A9 9 0 1 0 12 21 A9 9 0 0 0 12 3 Z M3 12 H21 M12 3 C15 6 15 18 12 21 M12 3 C9 6 9 18 12 21',
  service: 'M12 3 V8 M8 8 H16 V12 A4 4 0 0 1 8 12 Z M12 16 V21',
  technique: 'M12 2 L20 6 V12 C20 17 16.5 20.5 12 22 C7.5 20.5 4 17 4 12 V6 Z M9 12 L11.2 14.2 L15.5 9.5',
};
export const CATEGORY = { incident: 'Incident', alert: 'Alert', host: 'Hosts and devices', account: 'Accounts', process: 'Processes', address: 'Network peers', service: 'Services', technique: 'ATT&CK techniques' };
/** the entity the analyst can re-centre the graph on, or null (processes, services, alerts and incidents have no entity page) */
export const expandable = (n) => (n && n.entity && !n.center ? n.entity : null);
