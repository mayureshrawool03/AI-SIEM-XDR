// Potential exposure if a host were compromised: the logic that needs no DOM (tested in frontend/test/exposure.test.cjs). The data comes from GET /api/exposure/host (backend/api/src/exposure/model.js).
// Nothing here adds evidence: it filters, sorts, counts and lays out what the API returned, and never turns "observed communication" into "can reach", "can administer" or "is compromised".
export const SCENARIO = 'Potential exposure if compromised';
export const KINDS = [['peer_host', 'Managed hosts'], ['peer_address', 'Other addresses'], ['listener', 'Listening services'], ['account', 'Accounts']];
export const KIND_LABEL = Object.fromEntries(KINDS); export const KIND_SINGULAR = { peer_host: 'Managed host', peer_address: 'Address', listener: 'Listening service', account: 'Account' };
export const NODE_TYPE = { peer_host: 'host', peer_address: 'address', listener: 'service', account: 'account' };
export const RELATION_LABEL = { outbound: 'Outbound connection', inbound: 'Inbound connection', listens_on: 'Listens on', runs_processes: 'Runs processes' };
export const FRESH = { current: ['b-ok', 'Current'], recent: ['b-medium', 'Recent'], old: ['b-high', 'Old'], unknown: ['b-muted', 'Unknown'] };
export const freshInfo = (s) => (Object.prototype.hasOwnProperty.call(FRESH, s) ? FRESH[s] : FRESH.unknown);
export const SOURCE_STATE = { ok: ['b-ok', 'Read'], empty: ['b-muted', 'Searched: nothing stored'], stale: ['b-high', 'Stale'], failed: ['b-critical', 'Failed'], not_collected: ['b-muted', 'Not collected'], partial: ['b-medium', 'Partial'] };
export const sourceInfo = (s) => (Object.prototype.hasOwnProperty.call(SOURCE_STATE, s) ? SOURCE_STATE[s] : SOURCE_STATE.failed);
export const RANGES = [['24h', 'Last 24 hours'], ['7d', 'Last 7 days']];
export const SORTS = ['priority', 'entity', 'relation', 'last', 'first', 'count', 'freshness'];
export const ASSET_ID = /^[A-Za-z0-9._:\-]{1,120}$/;

/** the address parameters of the view; unknown values are dropped */
export function filtersOf(f = {}) {
  return { host: ASSET_ID.test(String(f.xh || '')) ? String(f.xh) : '', mode: f.xm === 'evidence' ? 'evidence' : 'exposure', range: RANGES.some((r) => r[0] === f.xr) ? f.xr : '7d',
    kind: KINDS.some((k) => k[0] === f.xk) ? f.xk : '', direction: ['outbound', 'inbound', 'none'].includes(f.xd) ? f.xd : '', fresh: Object.keys(FRESH).includes(f.xf) ? f.xf : '', q: typeof f.xq === 'string' ? f.xq.slice(0, 80) : '',
    sort: SORTS.includes(f.xs) ? f.xs : 'priority', desc: f.xo === 'asc' ? false : true, limit: [200, 400, 500].includes(parseInt(f.xl, 10)) ? parseInt(f.xl, 10) : 200 };
}
export function paramsOf(c) { const o = {}; if (c.host) o.xh = c.host; if (c.mode === 'evidence') o.xm = 'evidence'; if (c.range !== '7d') o.xr = c.range; if (c.kind) o.xk = c.kind; if (c.direction) o.xd = c.direction; if (c.fresh) o.xf = c.fresh; if (c.q) o.xq = c.q; if (c.sort !== 'priority') o.xs = c.sort; if (!c.desc) o.xo = 'asc'; if (c.limit !== 200) o.xl = c.limit; return o; }

const hay = (i) => `${i.entity.label} ${i.entity.ip || ''} ${i.relation_text} ${i.service || ''} ${(i.processes || []).join(' ')} ${i.port || ''} ${i.proto || ''} ${i.criticality || ''}`.toLowerCase();
/** the rows of the companion table that pass the filters (the graph and the table show the same items) */
export function rowsOf(items, c) {
  const q = (c.q || '').trim().toLowerCase();
  return (items || []).filter((i) => (!c.kind || i.kind === c.kind) && (!c.direction || i.direction === c.direction) && (!c.fresh || (i.freshness && i.freshness.state === c.fresh)) && (!q || hay(i).includes(q)));
}
const FRESH_ORDER = { current: 0, recent: 1, old: 2, unknown: 3 };
export function sortRows(rows, key, desc) {
  const val = { priority: (i) => i.priority || 0, entity: (i) => i.entity.label.toLowerCase(), relation: (i) => i.relation_text.toLowerCase(), last: (i) => i.last || '', first: (i) => i.first || '', count: (i) => i.count || 0, freshness: (i) => FRESH_ORDER[(i.freshness || {}).state] ?? 3 }[SORTS.includes(key) ? key : 'priority'];
  const out = rows.slice().sort((a, b) => { const x = val(a); const y = val(b); return x < y ? -1 : x > y ? 1 : a.id.localeCompare(b.id); });
  return desc ? out.reverse() : out;
}

/** the figures above the graph, each with what it counts and what it does not */
export function summaryTiles(s, sources = []) {
  const l = s.listeners; const bad = (k) => (sources || []).find((x) => x.key === k && ['failed', 'not_collected'].includes(x.state));
  const unread = (t, k) => { const b = bad(k); return b ? { ...t, value: '—', sub: `Not known: the ${b.label.toLowerCase()} could not be read. This is not "none".` } : t; };
  return [
    { key: 'hosts', label: 'Managed hosts observed communicating', value: s.managed_hosts_total, sub: `${s.managed_hosts_outbound} outbound · ${s.managed_hosts_inbound} inbound. Communication only: not "can reach" or "can administer".` },
    { key: 'services', label: 'Services observed in use on those hosts', value: s.services_observed, sub: 'Distinct peer, port and protocol seen in outbound connections.' },
    { key: 'unmanaged', label: 'Other addresses communicated with', value: s.unmanaged_peers, sub: `${s.public_addresses} public · the rest private. No managed host lists them.` },
    { key: 'listeners', label: 'Services listening on this host', value: l.total, sub: `${l.wildcard} on all interfaces · ${l.interface} on one address · ${l.loopback} loopback only${l.unknown_owner ? ` · ${l.unknown_owner} with no owner process` : ''}.` },
    { key: 'accounts', label: 'Accounts running processes', value: s.accounts, sub: 'From the process inventory. No credential is collected or shown.' },
    { key: 'indirect', label: 'Indirect (second-hop) hosts', value: s.indirect_hosts, sub: 'Only after you expand a peer, and only from that peer\'s own records.' },
  ].map((t) => (['hosts', 'services', 'unmanaged'].includes(t.key) ? unread(t, 'connections') : t.key === 'listeners' ? unread(t, 'listeners') : t.key === 'accounts' ? unread(t, 'processes') : t));
}

/** the strip of sources: what was read, what failed and what is not collected. Sorted so the problems come first. */
export function sourceStrip(sources) {
  const rank = { failed: 0, stale: 1, partial: 2, empty: 3, ok: 4, not_collected: 5 };
  return (sources || []).map((s) => { const [tone, label] = sourceInfo(s.state); return { ...s, tone, state_label: label }; }).sort((a, b) => (rank[a.state] ?? 0) - (rank[b.state] ?? 0) || a.label.localeCompare(b.label));
}
/** the notice about incomplete data, or null when every source was read */
export function partialNotice(d) {
  const bad = (d.sources || []).filter((s) => ['failed', 'stale', 'partial'].includes(s.state)); if (!bad.length) return null;
  const failed = bad.filter((s) => s.state === 'failed');
  return { tone: failed.length ? 'rc-warn' : '', failed: failed.map((s) => s.key), text: `${failed.length ? `${failed.length} source(s) could not be read: ${failed.map((s) => `${s.label} (${s.error || 'failed'})`).join('; ')}. ` : ''}${bad.filter((s) => s.state !== 'failed').map((s) => `${s.label}: ${s.note || s.state}`).join(' ')} What is shown is only what was read; a source that failed is not "nothing found".`.trim() };
}
export const refreshedText = (d, now = Date.now()) => { const t = Date.parse(d.refreshed_at || ''); if (!Number.isFinite(t)) return 'Refresh time not recorded.'; const s = Math.max(0, Math.round((now - t) / 1000)); return `Refreshed ${s < 90 ? s + ' s' : Math.round(s / 60) + ' min'} ago${d.newest_evidence ? '; newest evidence ' + d.newest_evidence.slice(0, 16).replace('T', ' ') + ' UTC' : ''}.`; };

// ------------------------------------------------------------------ the graph
export const centreId = (d) => 'h:' + (d.host ? d.host.asset_id : 'host');
/** nodes and edges for the picture, from the items that pass the filters. At most `limit` entities are drawn (listed first by priority); the rest are counted, never dropped silently.
 *  hop: extra nodes/edges from expansions (indirect). */
export function graphOf(d, items, { limit = 40, hop = [] } = {}) {
  const centre = { id: centreId(d), type: 'host', label: d.host ? d.host.hostname : 'host', center: true, fact: 'observed', count: 1, refs: [], type_label: 'Selected host' };
  const nodes = new Map([[centre.id, centre]]); const edges = new Map(); const shown = []; const hidden = { total: 0, by: {} };
  for (const i of items) {
    const id = i.entity.id; const fresh = !nodes.has(id);
    if (fresh && nodes.size - 1 >= limit) { hidden.total++; hidden.by[i.kind] = (hidden.by[i.kind] || 0) + 1; continue; }
    if (fresh) nodes.set(id, { id, type: NODE_TYPE[i.kind], label: i.entity.label, fact: i.identity && i.identity.basis === 'inferred' ? 'inferred' : 'observed', count: i.count || 1, refs: [], type_label: KIND_SINGULAR[i.kind], item: i.id, first: i.first, last: i.last });
    else nodes.get(id).count += i.count || 0;
    shown.push(i.id);
    if (i.kind === 'peer_host' || i.kind === 'peer_address') {
      const out = i.direction === 'outbound'; const from = out ? centre.id : id; const to = out ? id : centre.id; const eid = `${from}>${to}:${i.proto}:${i.port}`;
      edges.set(eid, { id: eid, from, to, kind: 'connection', label: `${i.port}/${i.proto}${i.service ? ' ' + i.service : ''}`, fact: 'observed', directed: true, direction_inferred: !/stated/.test(i.direction_basis || ''), direction: i.direction, count: i.count, item: i.id });
    } else if (i.kind === 'listener') { const eid = `${centre.id}>${id}:listens`; edges.set(eid, { id: eid, from: centre.id, to: id, kind: 'listens', label: 'listens', fact: 'observed', directed: false, count: 1, item: i.id, bind: i.bind && i.bind.kind }); }
    else { const eid = `${centre.id}>${id}:runs`; edges.set(eid, { id: eid, from: centre.id, to: id, kind: 'runs', label: 'runs processes', fact: 'observed', directed: false, count: i.count, item: i.id }); }
  }
  for (const x of hop) {
    if (!nodes.has(x.via) ) continue;
    if (!nodes.has(x.node.id)) nodes.set(x.node.id, { ...x.node, indirect: true, hop: 2, via: x.via_label });
    const eid = `${x.edge.from}>${x.edge.to}:hop:${x.edge.label}`; if (!edges.has(eid)) edges.set(eid, { ...x.edge, id: eid, indirect: true, kind: 'connection' });
  }
  return { nodes: [...nodes.values()], edges: [...edges.values()], hidden, shown };
}
/** an expansion: what ONE peer's own records say it communicated with. Only peers, only from its records, never the selected host again, capped. Marked indirect. */
export function hopFrom(peerNodeId, peerLabel, peerData, selfNodeId, cap = 30) {
  const out = []; const seen = new Set([selfNodeId, peerNodeId]);
  for (const i of peerData.items || []) {
    if (out.length >= cap) break; if (!['peer_host', 'peer_address'].includes(i.kind)) continue; if (seen.has(i.entity.id)) continue; seen.add(i.entity.id);
    const o = i.direction === 'outbound';
    out.push({ via: peerNodeId, via_label: peerLabel, node: { id: i.entity.id, type: NODE_TYPE[i.kind], label: i.entity.label, fact: i.identity && i.identity.basis === 'inferred' ? 'inferred' : 'observed', count: i.count || 1, refs: [], type_label: KIND_SINGULAR[i.kind] + ' (indirect)', first: i.first, last: i.last },
      edge: { from: o ? peerNodeId : i.entity.id, to: o ? i.entity.id : peerNodeId, label: `${i.port}/${i.proto}`, fact: 'observed', directed: true, direction_inferred: !/stated/.test(i.direction_basis || ''), direction: i.direction, count: i.count }, item: i });
  }
  return out;
}
/** the facts of one item for the detail panel, in the order an analyst needs them */
export function detailOf(i) {
  const [, fresh] = freshInfo(i.freshness && i.freshness.state);
  const rows = [['Entity', `${KIND_SINGULAR[i.kind]}: ${i.entity.label}${i.entity.ip && i.entity.ip !== i.entity.label ? ' (' + i.entity.ip + ')' : ''}`], ['Relationship', i.relation_text], ['How it is known', i.basis === 'observed' ? `Observed. ${i.basis_text}` : `Inferred. ${i.basis_text}`],
    ['Identity', i.identity ? i.identity.text : ''], ['Direction', i.direction === 'none' ? 'None: not a connection.' : `${i.direction}. ${i.direction_basis}`], ['Source', (i.sources || []).join('; ')], ['First observed', i.first ? i.first.replace('T', ' ').slice(0, 19) + ' UTC' : 'not recorded'], ['Last observed', i.last ? i.last.replace('T', ' ').slice(0, 19) + ' UTC' : 'not recorded'],
    ['Freshness', `${fresh}${i.freshness && i.freshness.text ? ': ' + i.freshness.text : ''}`], ['Observed in', i.connections ? `${i.count} snapshot(s), ${i.connections} distinct connection(s)` : `${i.count} record(s)`], ['Observation confidence', `${i.confidence.level}: ${i.confidence.text}`]];
  if (i.bind) rows.push(['Bind', `${i.bind.kind} (${i.bind.address || 'address not recorded'}). ${i.bind.text}`]);
  if ((i.processes || []).length) rows.push(['Process', i.processes.join(', ')]); if (i.user) rows.push(['Runs as', i.user]);
  if (i.criticality) rows.push(['Criticality (set by an administrator)', i.criticality + (i.environment ? ', ' + i.environment : '')]);
  return rows.filter((r) => r[1] !== '');
}
/** a link into the console, only ever an internal address the API built */
export const safeHref = (href) => (typeof href === 'string' && /^#\/[a-z0-9-]+(\?[A-Za-z0-9_.~%&=:,+\-]*)?$/i.test(href) ? href : '');
export const exposureHref = (host, incident) => `#/blast?xh=${encodeURIComponent(host)}${incident ? '&incident=' + encodeURIComponent(incident) : ''}`;

// ------------------------------------------------------------------ layout
const GROUP_ORDER = { host: 0, address: 1, service: 2, account: 3 };
/** A star graph (one host, many things attached to it) is laid out in two columns, one on each side of the host, not by a force simulation (which piles every leaf into one blob) or on rings (where the
 *  lines to an outer ring run through the names on the inner one). Every entity has its own row and its name is written on the OUTER side of its node, so no line crosses a name. Entities of one kind sit
 *  together, indirect (second-hop) ones go in a further column on the side of the peer they came from, and the same input always gives the same picture. Dragged positions in `pinned` win. */
export const LABEL_ROOM = 240;                  // pixels kept beside a column for the names
export function columnLayout(nodes, { pinned = new Map(), edges = [], row = 46, x = 300, hopX = 600 } = {}) {
  const pos = new Map(); const centre = nodes.find((n) => n.center);
  if (centre) pos.set(centre.id, pinned.get(centre.id) || { x: 0, y: 0 });
  const order = (a, b) => (GROUP_ORDER[a.type] ?? 9) - (GROUP_ORDER[b.type] ?? 9) || String(a.label).localeCompare(String(b.label));
  const direct = nodes.filter((n) => !n.center && !n.indirect).sort(order); const half = Math.ceil(direct.length / 2);
  const column = (list, cx) => list.forEach((n, k) => pos.set(n.id, pinned.get(n.id) || { x: cx, y: (k - (list.length - 1) / 2) * row }));
  column(direct.slice(0, half), x); column(direct.slice(half), -x);
  const hops = nodes.filter((n) => !n.center && n.indirect).sort(order); const sides = [[], []];
  for (const n of hops) { const e = edges.find((q) => q.indirect && (q.from === n.id || q.to === n.id)); const peer = e && pos.get(e.from === n.id ? e.to : e.from); sides[peer && peer.x < 0 ? 1 : 0].push(n); }
  column(sides[0], hopX); column(sides[1], -hopX);
  let minX = Infinity; let minY = Infinity; let maxX = -Infinity; let maxY = -Infinity;
  for (const p of pos.values()) { minX = Math.min(minX, p.x - (p.x < 0 ? LABEL_ROOM : 40)); maxX = Math.max(maxX, p.x + (p.x > 0 ? LABEL_ROOM : 40)); minY = Math.min(minY, p.y - 30); maxY = Math.max(maxY, p.y + 50); }
  if (!pos.size) { minX = minY = maxX = maxY = 0; }
  return { pos, width: maxX - minX, height: maxY - minY, bounds: { minX, minY, maxX, maxY } };
}
/** which labels are drawn: connection labels only while the graph is small or the edge touches the selection; the "listens" and "runs processes" lines are never labelled (the icon says it) */
export const edgeLabelShown = (e, { edgeCount, selected }) => !!selected || (e.kind === 'connection' && edgeCount <= 12);
