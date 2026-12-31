// Blast Radius page (sidebar, #/blast): pick an incident and a time range and read its blast radius, plus the entities that records of MORE THAN ONE incident name.
// The graph, table, evidence and filters are the same component as the incident page's "Blast radius" section (blastpanel.js): one implementation, two places to reach it.
// Nothing here reads traffic or the inventory for its own sake: an entity appears only when a stored record of an incident names it.
import { h, api, table, empty, section, ftime, num } from './lib.js';
import { blastView } from './blastpanel.js';
import * as P from './blastpagelogic.js';
import { exposureView, incidentExposure } from './exposurepanel.js';
import * as X from './exposure.js';

const muted = (t) => h('div', { class: 'muted small' }, t);
const badge = (cls, text) => h('span', { class: 'badge ' + cls }, text);
const link = (href, text) => h('a', { href: P.safeLink(href) }, text);
const when = (iso) => (iso ? ftime(String(iso).replace('T', ' ').replace('Z', '')) : 'not recorded');

/** ui: { setF, header(title, sub, actions), href(page, params), sevBadge(s) } supplied by the console */
export function blastPage(f, ui) {
  const c = P.filtersOf(f); const out = h('div', { class: 'blast-page' });
  out.append(ui.header('Blast Radius', 'What the records of an incident link it to: affected hosts, accounts, processes, network peers and services. Observed links come from stored alerts and events; inferred ones are labelled. Nothing here says an attack succeeded.'));
  const sel = h('select', { 'aria-label': 'Incident', onchange: (e) => ui.setF({ incident: e.target.value, bt: '', bf: '', bk: '', bfrom: '', bto: '', bq: '', bn: '', bl: '' }) });
  const range = h('select', { 'aria-label': 'Time range', onchange: (e) => ui.setF({ range: e.target.value, incident: '', bn: '' }) }, P.RANGES.map(([v, l]) => h('option', { value: v, selected: c.range === v }, l)));
  const status = h('select', { 'aria-label': 'Incident status', onchange: (e) => ui.setF({ status: e.target.value, incident: '' }) }, P.STATUSES.map(([v, l]) => h('option', { value: v, selected: c.status === v }, l)));
  const kind = h('select', { 'aria-label': 'Centre the graph on', onchange: (e) => { if (e.target.value === 'incident') ui.setF({ etype: '', eid: '', bn: '', bl: '' }); else { eType = e.target.value; ent.focus(); } } }, P.CENTERS.map(([v, l]) => h('option', { value: v, selected: (c.etype || 'incident') === v }, l)));
  let eType = c.etype; const ent = h('input', { type: 'text', 'aria-label': 'Host name or id, account, or IP address', placeholder: 'host name, account or IP', value: c.eid, onkeydown: (e) => { if (e.key === 'Enter') go(); } });
  const go = () => { const t = eType || (kind.value !== 'incident' ? kind.value : ''); if (t && ent.value.trim()) ui.setF({ etype: t, eid: ent.value.trim(), incident: '', bt: '', bf: '', bk: '', bfrom: '', bto: '', bq: '', bn: '', bl: '' }); };
  out.append(h('div', { class: 'toolbar', role: 'search' }, h('label', {}, 'Time range ', range), h('label', {}, 'Centre on ', kind), h('label', {}, 'Incidents ', status), h('label', {}, 'Incident ', sel), h('label', {}, 'Entity ', ent), h('button', { onclick: go }, 'Show')));
  const body = h('div', {}); out.append(body);
  // the list of incidents in scope feeds the picker, the overview table and the "nothing in scope" state
  section(body, () => api('/incidents' + P.listQuery(c)), (list) => {
    const rows = (list.items || list.incidents || list.rows || []); sel.replaceChildren(h('option', { value: '' }, rows.length ? 'Choose an incident…' : 'No incident in this scope'), ...rows.map((r) => h('option', { value: r.incident_id, selected: c.incident === r.incident_id }, P.optionText(r))));
    const wrap = h('div', {});
    const xc = X.filtersOf(f);
    if (xc.host && !c.incident) { wrap.append(h('div', { class: 'row', style: { margin: '8px 0' } }, h('button', { class: 'lnk', onclick: () => ui.setF({ xh: '', xm: '', xk: '', xd: '', xf: '', xq: '', xs: '', xo: '', xl: '' }) }, '← All incidents')), exposureView(xc.host, { c: xc, setF: ui.setF })); return wrap; }
    if (c.etype && c.eid) { wrap.append(entityView(c, ui)); return wrap; }
    if (c.incident) { wrap.append(selected(c, ui, rows, xc)); return wrap; }
    wrap.append(overview(c, ui, rows, list)); return wrap;
  }, 'No incidents.', 'Reading incidents…');
  return out;
}

function selected(c, ui, rows, xc) {
  const box = h('div', {}); const row = rows.find((r) => r.incident_id === c.incident);
  box.append(h('div', { class: 'row', style: { gap: '10px', alignItems: 'center', flexWrap: 'wrap', margin: '8px 0' } }, h('b', {}, row ? row.title : c.incident), row ? badge('b-muted', row.severity || 'severity not set') : null,
    link(`#/incident?id=${encodeURIComponent(c.incident)}&tab=blast`, 'Open in incident investigation'), h('button', { class: 'lnk', onclick: () => ui.setF({ incident: '', bn: '', bl: '' }) }, '← All incidents')));
  // The exposure of the chosen host loads from its own small endpoints (bounded, partial-tolerant). The older incident evidence graph is a second mode that loads only when asked for.
  const evidence = () => { const inner = h('div', {}); section(inner, () => api(`/incident/${encodeURIComponent(c.incident)}/blast${c.limit ? '?limit=' + c.limit : ''}`), (d) => blastView(d, { id: c.incident, blast: c.blast, limit: c.limit }, { setF: ui.setF, addressOf: (p) => ui.href('blast', { incident: c.incident, range: c.range, status: c.status, ...p }), entityHref: (e) => P.entityHref(e, c) }), 'No blast radius data.', 'Reading the incident’s records…'); return inner; };
  box.append(incidentExposure(c.incident, { c: xc, setF: ui.setF, evidence, hideTitle: true }));
  return box;
}

function overview(c, ui, rows, list) {
  const wrap = h('div', {});
  if (!rows.length) return empty('No incident in this scope.', 'Widen the time range or choose "All incidents". An incident appears once the correlation engine groups alerts; with no incident there is nothing to link.');
  wrap.append(h('section', { class: 'panel' }, h('h3', {}, `Incidents in scope (${num(list.total != null ? list.total : rows.length)})`), muted('Select one to see the entities its records name.'),
    table([{ label: 'Incident', render: (r) => h('button', { class: 'lnk', onclick: () => ui.setF({ incident: r.incident_id }) }, r.title) }, { label: 'Severity', render: (r) => r.severity || '' }, { label: 'Alerts', render: (r) => num(r.alert_count) }, { label: 'First record', render: (r) => when(r.first_ts) }, { label: 'Latest record', render: (r) => when(r.last_ts) },
      { label: '', render: (r) => h('button', { onclick: () => ui.setF({ incident: r.incident_id }) }, 'View blast radius') }], rows)));
  const sh = h('div', {}); wrap.append(sh);
  section(sh, () => api('/blast/shared?range=' + c.range), (d) => sharedPanel(d, ui), 'Nothing shared.', 'Looking for entities named by more than one incident…');
  return wrap;
}
function sharedPanel(d, ui) {
  return h('section', { class: 'panel' }, h('h3', {}, `Entities named by more than one incident (${d.total})`), muted(d.note),
    d.entities.length ? table([{ label: 'Type', key: 'type_label' }, { label: 'Entity', render: (e) => h('button', { class: 'lnk mono', title: 'Draw the graph around this entity', onclick: () => ui.setF({ etype: e.type, eid: e.type === 'host' ? e.value : e.label, incident: '' }) }, e.label) }, { label: 'Incidents', render: (e) => h('span', {}, e.incidents.map((id, i) => h('span', {}, i ? ', ' : '', h('button', { class: 'lnk mono', onclick: () => ui.setF({ incident: id }) }, id))), e.incident_count > e.incidents.length ? ` (+${e.incident_count - e.incidents.length} more)` : '') }, { label: 'Count', key: 'incident_count' }], d.entities)
      : empty('No host, account or address is named by two or more incidents in this range.', 'This only means no record links the same entity to more than one incident; it is not evidence that the incidents are unrelated.'));
}

/** the graph around one host, account or address: every incident in the range whose alerts name it */
function entityView(c, ui) {
  const box = h('div', {}); const ctr = P.centerOf(c);
  box.append(h('div', { class: 'row', style: { gap: '10px', alignItems: 'center', flexWrap: 'wrap', margin: '8px 0' } }, h('b', {}, `${c.etype} ${c.eid}`), h('button', { class: 'lnk', onclick: () => ui.setF({ etype: '', eid: '', bn: '', bl: '' }) }, '← All incidents')));
  const inner = h('div', {}); box.append(inner);
  section(inner, () => api(ctr.path), (d) => h('div', {}, d.truncated ? h('div', { class: 'notice', role: 'status' }, d.truncated_note) : null, (d.notes || []).length ? h('div', { class: 'notice', role: 'status' }, d.notes.join(' ')) : null,
    blastView(d, { id: c.eid, blast: c.blast, limit: c.limit }, { setF: ui.setF, addressOf: (p) => ui.href('blast', { etype: c.etype, eid: c.eid, range: c.range, status: c.status, ...p }), entityHref: (e) => P.entityHref(e, c) })), 'No blast radius data.', 'Reading the records that name this entity…');
  return box;
}
