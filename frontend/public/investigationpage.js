// Incident investigation page: one incident as nine full-page sections (#/incident?id=…&tab=…). Every section is read from /api/incident/:id/:tab, which computes it from stored records
// without a model; the AI assessment is its own section, labelled, and changes nothing. The selected incident, section and filters live in the address, so a link opens exactly this view.
// Nothing here blocks traffic, isolates a host, notifies anyone or runs a command: analyst actions are recorded in the audit trail, and response actions go through the Response Actions page.
import { h, api, table, empty, section, modal, toast, ftime, num } from './lib.js';
import * as I from './investigation.js';
import { blastView } from './blastpanel.js';
import { incidentExposure } from './exposurepanel.js';
import * as X from './exposure.js';

const badge = (cls, text, title) => h('span', { class: 'badge ' + cls, title: title || null }, text);
const card = (title, ...kids) => h('div', { class: 'panel' }, h('h3', {}, title), h('div', {}, ...kids));
const muted = (t) => h('div', { class: 'muted small' }, t);
const notice = (t, warn) => h('div', { class: 'notice', role: 'status', style: warn ? {} : { borderLeftColor: 'var(--accent)' } }, t);
const when = (iso) => (iso ? ftime(String(iso).replace('T', ' ').replace('Z', '')) : 'not recorded');
const link = (href, text, cls) => h('a', { href: I.safeLink(href), class: cls || null }, text);
const list = (xs, none) => (xs && xs.length ? h('ul', { class: 'plain' }, xs.map((x) => h('li', {}, x))) : none === '' ? null : muted(none || 'None.'));          // an empty list with an empty message prints nothing (it used to print a stray "None.")
const pre = (obj) => h('pre', { class: 'mono small', style: { whiteSpace: 'pre-wrap', maxHeight: '260px', overflow: 'auto' } }, JSON.stringify(obj, null, 2));
const sevCls = (s) => 'b-' + s;

/** ui: { setF, header(title, sub, actions), statusBadge(s), sevBadge(s), levelBadge(n), can(perm), href(page, params) } supplied by the console */
export function incidentInvestigation(f, ui) {
  const c = I.filtersOf(f); const out = h('div', { class: 'incident-investigation', 'data-incident': c.id });
  if (!c.id) return h('div', {}, ui.header('Incident investigation', 'This address has no valid incident id.'), empty('No incident selected.', 'Open an incident from the Incidents list.'));
  out.append(ui.header('Incident investigation', 'Everything is computed from stored records by fixed rules. The AI assessment is separate, labelled, and changes nothing.'), h('p', {}, link('#/incidents', '← All incidents')));
  out.append(h('div', { class: 'tabs', role: 'tablist' }, I.TABS.map(([id, label]) => h('a', { class: 'tab', role: 'tab', 'aria-selected': c.tab === id ? 'true' : 'false', href: I.incidentHref(c.id, id) }, label))));
  const body = h('div', { 'data-reload': '1' });
  if (c.tab === 'blast') {
    // The Blast radius tab no longer waits for the whole incident bundle: it reads the incident's affected hosts and the chosen host's exposure from small, bounded endpoints, each with its own error and retry.
    // The earlier evidence graph is still here as a second mode and loads only when asked for.
    const xc = X.filtersOf(f); const evidence = () => { const inner = h('div', {}); section(inner, () => api(`/incident/${encodeURIComponent(c.id)}/blast${c.limit ? '?limit=' + c.limit : ''}`), (d) => blastView(d, c, { ...ui, entityHref: (e) => `#/blast?etype=${encodeURIComponent(e.type)}&eid=${encodeURIComponent(e.id)}` }), 'Nothing to show.', 'Reading the incident’s records…'); return inner; };
    out.append(incidentExposure(c.id, { c: xc, setF: ui.setF, evidence }));
    return out;
  }
  const query = c.tab === 'timeline' && c.kind ? `?kind=${encodeURIComponent(c.kind)}` : c.tab === 'events' && c.offset ? `?offset=${c.offset}` : c.tab === 'blast' && c.limit ? `?limit=${c.limit}` : '';
  const run = section(body, () => api(`/incident/${encodeURIComponent(c.id)}/${c.tab}${query}`), (d) => view(c, d, ui, () => run()), 'Nothing to show.', 'Reading the incident…');
  body._reload = run; out.append(body); return out;
}

function view(c, d, ui, reload) {
  const wrap = h('div', {}); wrap.append(headerView(d.header, c, ui, reload));
  wrap.append(({ overview: overviewView, evidence: evidenceView, timeline: timelineView, network: networkView, blast: (d, c, ui) => blastView(d, c, { ...ui, entityHref: (e) => `#/blast?etype=${encodeURIComponent(e.type)}&eid=${encodeURIComponent(e.id)}` }), detections: detectionsView, assets: assetsView, ai: aiView, actions: actionsView, events: eventsView })[c.tab](d, c, ui, reload));
  return wrap;
}

// ------------------------------------------------------------------ header: who, what, when, and the quick analyst controls
function headerView(hd, c, ui, reload) {
  const conc = hd.conclusion;
  const quick = hd.can.triage && !['dismissed', 'resolved'].includes(hd.status) ? h('div', { class: 'row', style: { gap: '6px', flexWrap: 'wrap' } },
    !hd.acknowledged ? h('button', { class: 'primary', onclick: () => actionDialog('acknowledge', hd, reload) }, 'Acknowledge') : null, hd.status === 'new' ? h('button', { onclick: () => actionDialog('review', hd, reload) }, 'Investigate') : null, h('button', { onclick: () => actionDialog('assign', hd, reload) }, hd.assignee ? 'Reassign' : 'Assign'),
    h('button', { onclick: () => location.hash = I.incidentHref(c.id, 'actions') }, 'More actions…')) : null;
  return h('section', { class: 'panel ev-summary' }, h('div', {},
    h('div', { class: 'ev-title' }, hd.title, hd.title !== hd.system_title ? h('span', { class: 'muted small' }, `  (corrected by ${hd.corrections.title.by}; system title: ${hd.system_title})`) : null),
    h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap', alignItems: 'center' } }, h('span', { class: 'mono small', title: 'Incident id' }, hd.incident_id), h('button', { class: 'lnk small', onclick: () => navigator.clipboard && navigator.clipboard.writeText(location.href).then(() => toast('Link to this view copied')) }, 'Copy link'),
      ui.statusBadge(hd.status), hd.synthetic ? badge('demo', 'demo') : null, conc ? badge(I.COMPROMISE_TONE[conc.value === 'attack_confirmed' ? 'confirmed_by_analyst' : ['benign', 'false_positive'].includes(conc.value) ? 'ruled_out_by_analyst' : 'indicators_present'], `Analyst: ${conc.label}`, `Recorded by ${conc.by} at ${conc.ts}`) : null),
    h('dl', { class: 'kv' }, ...[['Assignee', hd.assignee ? `${hd.assignee}${hd.assigned_by ? ` (assigned by ${hd.assigned_by})` : ''}` : 'Unassigned'], ['Due', hd.due_ts ? `${when(hd.due_ts)}${hd.overdue ? ' · OVERDUE' : ''}` : 'not set'], ['First detected', when(hd.first_detected)], ['Latest activity', when(hd.latest_activity)], ['Duration', `${I.durationText(hd.duration_s)} between the first and the latest alert`],
      ['Acknowledged', hd.acknowledged ? `by ${hd.acknowledged.by}, ${when(hd.acknowledged.ts)}` : 'not yet'], ['Alerts', num(hd.alert_count)]].flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)])),
    hd.new_evidence_since_last_action ? notice('New evidence arrived after the last analyst action on this incident. Review it.', true) : null, (hd.notes || []).length ? notice(hd.notes.join(' '), true) : null, quick));
}

// ------------------------------------------------------------------ overview
function overviewView(d, c, ui, reload) {
  const k = d.concepts; const f = d.facts; const out = h('div', {});
  out.append(card('What happened', h('p', {}, d.summary), muted('Assembled from the linked alerts and events by fixed rules: no AI. It describes detections and attempts; it does not say whether an attack succeeded.')));
  const fact = (label, v, fmt) => { const x = I.valueOf(v, fmt); return [h('dt', {}, label), h('dd', {}, x.unavailable ? h('span', { class: 'muted' }, 'Unavailable', h('span', { class: 'small' }, ' · ' + x.note)) : h('span', {}, x.text, x.note ? h('span', { class: 'muted small' }, ' · ' + x.note) : null))]; };
  out.append(card('Source, destination and signature', h('dl', { class: 'kv' }, ...fact('Source', f.source, (x) => x + (f.source.more ? ` and ${f.source.more} more` : '') + (f.source.owner ? ` (${f.source.owner})` : '')), ...fact('Destination', f.destination, (x) => x + (f.destination.more ? ` and ${f.destination.more} more` : '') + (f.destination.owner ? ` (${f.destination.owner})` : '') + (f.ports.length ? ` port ${f.ports.slice(0, 4).join(', ')}` : '')),
    ...fact('Direction', f.direction), ...fact('Signature', f.signature), ...fact('Firewall action', f.firewall_action, (x) => I.FIREWALL_LABEL[x] || x), ...fact('Target asset', f.target_asset, (x) => x + (f.target_asset.more ? ` and ${f.target_asset.more} more` : ''))), muted('"Unavailable" means no linked record states it. It is never filled in by a guess.')));
  const concept = (title, help, ...kids) => h('div', { class: 'panel' }, h('h3', { title: help }, title), h('div', {}, muted(help), ...kids));
  // two columns, each filled with cards that add up to about the same height (CSS columns left large gaps when one card was much taller than the rest)
  out.append(h('div', { class: 'ev-cols' },
    h('div', { class: 'ev-col' },
    concept('Severity', I.CONCEPT_HELP.severity, h('div', {}, ui.sevBadge(k.severity.value), k.severity.base !== k.severity.value ? h('span', { class: 'muted small' }, ` raised from ${k.severity.base}`) : null), list(k.severity.reasons)),
    concept('Risk score', I.CONCEPT_HELP.risk, h('div', { style: { fontSize: '22px' } }, I.riskText(k.risk)), table([{ label: 'Component', key: 'label' }, { label: 'Calculation', render: (p) => h('span', { class: 'mono small', style: { whiteSpace: 'nowrap' } }, p.formula) }, { label: 'Points', render: (p) => `${p.points}` }, { label: 'Why', key: 'why' }], k.risk.parts), muted(`Sum ${k.risk.sum}, limited to 1–100. ${k.risk.note}`),
      k.priority.value ? muted(`Queue priority ${k.priority.value}: ${k.priority.meaning}`) : null, list(k.priority.notes, '')),
    card('Affected assets', d.affected_assets.length ? h('ul', { class: 'plain' }, d.affected_assets.map((a) => h('li', {}, link(a.href, a.hostname), ` · ${a.os || 'OS not reported'}${a.criticality ? ' · criticality ' + a.criticality : ' · criticality not set'}`, link(I.incidentHref(c.id, 'assets'), ' context')))) : muted('No affected host is recorded.')),
    card('Evidence summary', h('p', {}, `${d.evidence.alerts} alert${d.evidence.alerts === 1 ? '' : 's'}, ${d.evidence.events_found} of ${d.evidence.events_linked} linked event${d.evidence.events_linked === 1 ? '' : 's'} found, ${d.detections_count} detection rule${d.detections_count === 1 ? '' : 's'}.`), link(I.incidentHref(c.id, 'evidence'), 'Open the evidence'), ' · ', link(I.incidentHref(c.id, 'events'), 'raw events'))
    ),
    h('div', { class: 'ev-col' },
    concept('Detection confidence', I.CONCEPT_HELP.confidence, h('div', { style: { fontSize: '22px' } }, `${k.confidence.band} (${k.confidence.score} of 100)`), table([{ label: 'Component', key: 'label' }, { label: 'Points', render: (p) => `${p.points > 0 ? '+' : ''}${p.points}` }, { label: 'Why', key: 'why' }], k.confidence.parts), muted(k.confidence.note)),
    concept('Firewall outcome', I.CONCEPT_HELP.firewall, badge(I.FIREWALL_TONE[k.firewall_outcome.state], I.FIREWALL_LABEL[k.firewall_outcome.state]), h('p', { class: 'small' }, k.firewall_outcome.text), h('div', { class: 'small' }, I.outcomeLine(k.firewall_outcome))),
    concept('Compromise assessment', I.CONCEPT_HELP.compromise, badge(I.COMPROMISE_TONE[k.compromise.state], k.compromise.label), k.compromise.by ? muted(`Recorded by ${k.compromise.by}, ${when(k.compromise.ts)}${k.compromise.note ? ': ' + k.compromise.note : ''}`) : null,
      k.compromise.indicators.length ? h('div', {}, h('h4', {}, 'Indicators in the evidence (leads, not conclusions)'), list(k.compromise.indicators.map((i) => i.text))) : null, h('h4', {}, 'What cannot be concluded'), list(k.compromise.cannot_conclude)),
    )));
  out.append(card('Outcome and next step', h('p', {}, h('b', {}, 'Outcome: '), I.outcomeLine(k.firewall_outcome), ' ', k.compromise.label + '.'), h('p', {}, h('b', {}, 'Recommended next analyst step: '), d.next_step.text, h('span', { class: 'muted small' }, ' (' + d.next_step.basis + ')')), link(I.incidentHref(c.id, 'actions'), 'Open recommended actions')));
  out.append(card('Notification delivery', notificationTable(d.notifications), muted('Delivered means the provider (Slack) confirmed it. A queued, failed or unconfirmed message is never counted as sent.')));
  out.append(card('What is missing, and what that changes', d.gaps.length ? h('ul', { class: 'plain' }, d.gaps.map((g) => h('li', {}, g.text, h('div', { class: 'muted small' }, 'Effect: ' + g.effect)))) : muted('No gap found in the linked evidence. Telemetry the platform does not collect is still not visible.')));
  return out;
}
function notificationTable(rows) {
  if (!rows || !rows.length) return muted('No notification has been recorded for this incident. Notifications are sent only for incidents that pass the alert policy, and only when a channel is configured.');
  return table([{ label: 'Channel', key: 'channel' }, { label: 'Type', key: 'type' }, { label: 'Status', render: (n) => badge(I.NOTIFICATION_TONE[n.status] || 'b-muted', n.status_label) }, { label: 'Attempts', render: (n) => num(n.attempts) },
    { label: 'Delivered', render: (n) => (n.confirmed ? when(n.delivered_at) : h('span', { class: 'muted' }, 'not confirmed')) }, { label: 'Detail', render: (n) => [n.last_error, n.next_attempt ? `next attempt ${when(n.next_attempt)}` : ''].filter(Boolean).join(' · ') }], rows);
}

// ------------------------------------------------------------------ evidence
function evidenceView(d, c, ui) {
  const q = h('input', { type: 'search', placeholder: 'search rule, host, address…', value: c.q, 'aria-label': 'Search evidence', onkeydown: (e) => e.key === 'Enter' && ui.setF({ q: e.target.value }) });
  const match = (x) => !c.q || JSON.stringify(x).toLowerCase().includes(c.q.toLowerCase());
  return h('div', {}, h('div', { class: 'toolbar' }, h('label', {}, 'Search', q)), notice(d.note),
    d.stored_note ? notice(d.stored_note, true) : null,
    card(`Alerts (${d.counts.alerts})`, table([{ label: 'Ref', key: 'ref' }, { label: 'Time', render: (a) => ftime(String(a.ts).replace('T', ' ').replace('Z', '')) }, { label: 'Rule', render: (a) => h('div', {}, h('div', {}, a.description), h('div', { class: 'muted small mono' }, a.rule_id)) }, { label: 'Level', render: (a) => ui.levelBadge(a.level) },
      { label: 'Host / user', render: (a) => `${a.host || '—'}${a.user ? ' · ' + a.user : ''}` }, { label: 'Addresses', render: (a) => (a.src_ip || a.dst_ip ? `${a.src_ip || '?'} → ${a.dst_ip || '?'}` : h('span', { class: 'muted' }, 'none recorded')) },
      { label: 'Source records', render: (a) => h('div', {}, link(a.href, 'alert'), ' ', (a.event_ids || []).map((id) => h('a', { class: 'mono small', style: { marginRight: '6px' }, href: `#/event?index=events&id=${encodeURIComponent(id)}` }, id.slice(0, 14)))) }], d.alerts.filter(match))),
    card(`Linked events (${d.counts.events_found} of ${d.counts.events_linked} found)`, d.events.length ? table([{ label: 'Event', render: (e) => (e.found ? link(e.href, e.event_id) : h('span', { class: 'mono' }, e.event_id)) }, { label: 'State', render: (e) => (e.found ? badge('b-ok', 'found') : badge('b-medium', 'not found', 'Outside retention or never stored; the alert that points to it is still shown')) },
      { label: 'Time', render: (e) => (e.ts ? ftime(String(e.ts).replace('T', ' ').replace('Z', '')) : '—') }, { label: 'Message', key: 'message' }, { label: 'Linked by', render: (e) => (e.linked_by || []).join(', ') }], d.events.filter(match)) : empty('No alert links an event id.', 'The alerts are still listed above.')),
    card('Entities seen in the alerts', h('dl', { class: 'kv' }, ...[['Hosts', (d.entities.hosts || []).map((x) => x.hostname).join(', ')], ['Users', (d.entities.users || []).join(', ')], ['Source addresses', (d.entities.src_ips || []).join(', ')], ['Destination addresses', (d.entities.dst_ips || []).join(', ')], ['Processes', (d.entities.processes || []).join(', ')]].flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v || h('span', { class: 'muted' }, 'none recorded'))]))));
}

// ------------------------------------------------------------------ timeline
function timelineView(d, c, ui) {
  const kinds = I.TIMELINE_KINDS.map(([k, l]) => h('a', { class: 'tab', role: 'tab', 'aria-selected': c.kind === k ? 'true' : 'false', href: I.incidentHref(c.id, 'timeline', { kind: k }) }, `${l}${k ? ` (${d.counts[k] || 0})` : ''}`));
  const inRange = (r) => (!c.from || r.ts >= c.from) && (!c.to || r.ts <= c.to); const rows = d.rows.filter(inRange);
  const from = h('input', { type: 'datetime-local', 'aria-label': 'From', value: c.from.slice(0, 16), onchange: (e) => ui.setF({ from: e.target.value ? new Date(e.target.value).toISOString() : '' }) }); const to = h('input', { type: 'datetime-local', 'aria-label': 'To', value: c.to.slice(0, 16), onchange: (e) => ui.setF({ to: e.target.value ? new Date(e.target.value).toISOString() : '' }) });
  const BADGE = { detection: 'b-critical', event: 'b-muted', analyst: 'b-ok', notification: 'b-medium', ai: 'b-medium' };
  return h('div', {}, h('div', { class: 'tabs', role: 'tablist' }, kinds), h('div', { class: 'toolbar' }, h('label', {}, 'From', from), h('label', {}, 'To', to), c.from || c.to ? h('button', { onclick: () => ui.setF({ from: '', to: '' }) }, 'Clear') : null), muted(d.note), d.truncated ? notice('The incident has more detection groups than the stored timeline holds.', true) : null,
    rows.length ? h('ol', { class: 'plain' }, rows.map((r) => h('li', { style: { padding: '6px 0', borderTop: '1px solid var(--line)' } }, h('div', { class: 'row', style: { gap: '8px', alignItems: 'center', flexWrap: 'wrap' } }, h('span', { class: 'nowrap small' }, when(r.ts), r.end ? ` → ${when(r.end)}` : ''), badge(BADGE[r.kind] || 'b-muted', r.kind), h('b', {}, r.title), r.count > 1 && r.kind === 'detection' ? h('span', { class: 'muted small' }, `× ${num(r.count)}`) : null),
      h('div', { class: 'muted small' }, r.detail), r.links && r.links.length ? h('div', { class: 'small' }, r.links.map((l) => h('a', { href: I.safeLink(l.href), class: 'mono', style: { marginRight: '8px' } }, l.label))) : null))) : empty('Nothing on the timeline for this filter.', 'Clear the filter or widen the time range.'));
}

// ------------------------------------------------------------------ network
function networkView(d) {
  const n = d.network;
  return h('div', {}, card('Summary', h('dl', { class: 'kv' }, ...[['Source', I.valueOf(n.source).text === 'Unavailable' ? 'Unavailable: ' + (n.source.why || '') : `${n.source.value}${n.source.more ? ` and ${n.source.more} more` : ''}`], ['Destination', n.destination.value ? `${n.destination.value}${n.destination.more ? ` and ${n.destination.more} more` : ''}` : 'Unavailable: ' + (n.destination.why || '')], ['Direction', n.direction.value ? `${n.direction.value} (${n.direction.basis})` : 'Unavailable: ' + (n.direction.why || '')],
    ['Signature', n.signature.value ? `${n.signature.value} (${n.signature.basis})` : 'Unavailable: ' + (n.signature.why || '')], ['Firewall outcome', `${I.FIREWALL_LABEL[n.firewall.state]}: ${n.firewall.text}`]].flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)]))),
    card(`Flows (${n.flows_total})`, n.flows.length ? table([{ label: 'Source → destination', render: (f) => h('div', {}, h('span', { class: 'mono' }, `${f.src || '?'} → ${f.dst || '?'}${f.dst_port ? ':' + f.dst_port : ''}${f.proto ? '/' + f.proto : ''}`), (f.src_owner || f.dst_owner) ? h('div', { class: 'muted small' }, [f.src_owner && `source is ${f.src_owner}`, f.dst_owner && `destination is ${f.dst_owner}`].filter(Boolean).join(' · ')) : null) },
      { label: 'Records', render: (f) => num(f.count) }, { label: 'First / last', render: (f) => `${when(f.first)} → ${when(f.last)}` }, { label: 'Firewall action', render: (f) => h('span', {}, f.actions.blocked ? badge('b-ok', `blocked ${f.actions.blocked}`) : null, ' ', f.actions.allowed ? badge('b-high', `allowed ${f.actions.allowed}`) : null, ' ', f.actions.unrecorded ? h('span', { class: 'muted small' }, `${f.actions.unrecorded} with no action recorded`) : null) },
      { label: 'Source records', render: (f) => f.refs.slice(0, 3).map((r) => h('a', { class: 'mono small', style: { marginRight: '6px' }, href: `#/event?index=${r.kind === 'alert' ? 'alerts' : 'events'}&id=${encodeURIComponent(r.id)}` }, String(r.id).slice(0, 12))) }], n.flows) : empty('No address is recorded on any linked alert or event.', 'Network activity cannot be shown without source and destination addresses.')),
    card('Limits', list(d.limits)));
}

// ------------------------------------------------------------------ detections
function detectionsView(d, c, ui) {
  return h('div', {}, notice(d.note), card(`Detections (${d.total})`, d.detections.length ? table([{ label: 'Severity', render: (x) => ui.levelBadge(x.level) }, { label: 'Risk points', render: (x) => h('span', { title: 'Level × 5' }, x.risk_points) }, { label: 'Detection', render: (x) => h('div', {}, h('div', {}, x.name), h('div', { class: 'muted small mono' }, x.rule_id, x.mitre_ids.length ? ' · ' + x.mitre_ids.join(', ') : '')) },
    { label: 'Matches', render: (x) => h('span', { title: 'Counted from ' + x.counted_from }, num(x.matches)) }, { label: 'Type', render: (x) => h('div', {}, badge('b-muted', x.kind_label, x.kind_explanation), h('div', { class: 'muted small' }, x.model_type)) },
    { label: 'Threshold', render: (x) => (x.threshold ? x.threshold : h('span', { class: 'muted' }, ['behavioral', 'statistical'].includes(x.kind) ? 'no fixed threshold (baseline comparison)' : 'not recorded on the alert')) }, { label: 'First observed', render: (x) => when(x.first_observed) }, { label: 'Last observed', render: (x) => when(x.last_observed) },
    { label: 'Alerts', render: (x) => x.alert_ids.slice(0, 2).map((id) => h('a', { class: 'mono small', style: { marginRight: '6px' }, href: `#/event?index=alerts&id=${encodeURIComponent(id)}` }, id.slice(0, 12))) }], d.detections.filter((x) => !c.q || JSON.stringify(x).toLowerCase().includes(c.q.toLowerCase()))) : empty('No detection is stored with this incident.')),
    card('What each type means', h('dl', { class: 'kv' }, ...Object.values(d.kinds).flatMap((k) => [h('dt', {}, k.label), h('dd', {}, k.explanation)]))));
}

// ------------------------------------------------------------------ asset context
function assetsView(d, c) {
  const un = d.unmapped;
  return h('div', {}, notice(d.note), (un.alerts_without_asset || un.addresses.length) ? notice(`${un.alerts_without_asset ? un.alerts_without_asset + ' alert(s) carry no asset id. ' : ''}${un.addresses.length ? 'Addresses mapping to no inventoried host: ' + un.addresses.join(', ') + '. ' : ''}This is not counted as safe or unsafe and changes none of the scores.` , true) : null,
    d.assets.length ? d.assets.map((a) => card(a.hostname, h('dl', { class: 'kv' }, ...[['Operating system', a.os || 'not reported'], ['Addresses', a.ips.join(', ') || 'none reported'], ['Last seen', when(a.last_seen)], ['Criticality / environment', `${a.criticality || 'not set'} / ${a.environment || 'not set'}`], ['Owner', a.owner || 'not set'], ['Alerts of this incident on the host', num(a.in_incident_alerts)], ['Alerts in the last 7 days', a.alerts_7d === null ? 'unavailable' : num(a.alerts_7d)],
      ['Vulnerabilities', a.vulnerabilities.unavailable ? 'unavailable' : a.vulnerabilities.none_open ? 'none open. ' + a.vulnerabilities.note : `${a.vulnerabilities.critical} critical, ${a.vulnerabilities.high} high, ${a.vulnerabilities.exploited} known exploited of ${a.vulnerabilities.total} open`],
      ['Failed configuration checks', a.config_failures.unavailable ? 'unavailable' : a.config_failures.length ? a.config_failures.map((x) => `${x.check_id} ${x.title} (${x.severity})`).join('; ') : 'none high or critical in the last 7 days, or no scan'], ['Services beyond localhost', a.exposed_services.unavailable ? 'unavailable' : a.exposed_services.length ? a.exposed_services.map((x) => `${x.service} ${x.port} (${x.verdict})`).join('; ') : 'none risky or to review, or no snapshot']].flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)])), h('div', { class: 'row' }, link(a.href, 'Host page'))))
      : empty('No affected host is recorded for this incident.'));
}

// ------------------------------------------------------------------ AI assessment
function aiView(d, c, ui, reload) {
  const a = d.ai; const out = h('div', {});
  let timer = null; const stop = () => { if (timer) { clearInterval(timer); timer = null; } };
  out.append(notice(I.AI_SEPARATE));
  out.append(card('AI assessment ', badge('b-medium', 'AI · advisory', 'A hypothesis written by a language model'), h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap', alignItems: 'center' } }, badge(a.model.state === 'ready' ? 'b-ok' : 'b-critical', a.model.state === 'ready' ? 'Model ready' : a.model.state), h('span', { class: 'small' }, `${a.model.provider || 'Ollama (local)'}${a.model.model ? ' · ' + a.model.model : ''}`), a.model.model && a.model.model !== a.model.expected_model ? h('span', { class: 'muted small' }, `(project standard ${a.model.expected_model})`) : null), muted(a.model.text || ''), muted(a.will_send)));
  const ask = h('button', { class: 'primary', disabled: !a.can_request || !a.enabled || (a.job && a.job.state === 'running') || a.model.state !== 'ready', title: !a.can_request ? 'Your role cannot request AI analysis' : !a.enabled ? 'AI analysis is turned off' : a.model.state !== 'ready' ? a.model.text : '', onclick: () => { modal('Analyse this incident with the model', (b, close) => { b.append(h('p', {}, a.will_send), h('p', {}, 'The request is recorded in the audit trail with your name. The result is shown here, separate from the deterministic findings.'));
    const go = h('button', { class: 'primary', onclick: async () => { go.disabled = true; try { const r = await api(`/incident/${encodeURIComponent(c.id)}/ai/analyze`, { method: 'POST', body: { confirm: true } }); close(); if (r.status === 'error') toast(r.error); reload(); } catch (e) { go.disabled = false; toast(e.message); } } }, 'Send and analyse'); b.append(h('div', { class: 'row' }, go, h('button', { onclick: close }, 'Cancel'))); }); } }, a.status === 'ok' ? 'Analyse again' : 'Analyse this incident');
  out.append(h('div', { class: 'row', style: { margin: '8px 0' } }, ask, !a.can_request ? muted('Your role cannot request AI analysis (the analyst role can).') : !a.enabled ? muted('AI analysis is turned off on this server.') : a.model.state !== 'ready' ? muted(a.model.text) : null));
  if (a.job && a.job.state === 'running') { out.append(notice(I.AI_JOB_TEXT.running)); timer = setInterval(async () => { if (!document.contains(out)) return stop(); try { const r = await api(`/incident/${encodeURIComponent(c.id)}/ai`); if (!r.ai.job || r.ai.job.state !== 'running') { stop(); reload(); } } catch { /* try again */ } }, 4000); }
  if (a.job && a.job.state === 'failed' && a.job.why) out.append(h('div', { class: 'notice', role: 'alert' }, h('b', {}, I.AI_JOB_TEXT.failed + ' '), a.job.why));
  if (a.status !== 'ok') { out.append(card('Status', badge(I.AI_STATUS_TONE[a.status] || 'b-muted', a.status), h('p', {}, a.message), a.error ? h('div', { class: 'muted small' }, 'Detail: ' + a.error) : null)); }
  else {
    const r = a.analysis;
    out.append(h('div', { class: 'callout' }, `Analysed ${when(a.ts)} with ${a.analysed_model || 'the configured model'} (${a.prompt_version}). `, a.stale ? badge('b-medium', 'evidence has changed since') : badge('b-ok', 'matches the current evidence'), ' ', a.labels.not_changed));
    if (a.stale) out.append(notice('The incident has new evidence since this analysis was written. Analyse again to include it.', true));
    out.append(card('Summary (hypothesis)', muted(a.labels.hypothesis), h('p', {}, r.summary || 'The summary was withheld (see below).'), muted(a.labels.confidence)));
    out.append(card('Statements and the evidence behind them', r.claims.length ? h('ul', { class: 'plain' }, r.claims.map((x) => h('li', {}, badge(x.kind === 'observed' ? 'b-ok' : 'b-medium', x.kind === 'observed' ? 'observed' : 'hypothesis'), ' ', x.text, h('div', { class: 'muted small' }, x.support), x.citations.map((cit) => h('div', { class: 'small' }, h('b', {}, cit.ref + ': '), cit.alerts.map((al) => (al.missing ? h('span', { class: 'muted' }, `${al.alert_id} (not stored) `) : h('span', {}, link(al.href, al.alert_id), ` ${when(al.ts)} · ${al.rule_id}${al.host ? ' · ' + al.host : ''}${al.src_ip ? ' · ' + al.src_ip : ''} · `, al.events.length ? al.events.map((e) => (e.found ? h('a', { class: 'mono', href: e.href, style: { marginRight: '6px' } }, e.event_id.slice(0, 14)) : h('span', { class: 'mono muted', style: { marginRight: '6px' } }, e.event_id.slice(0, 14) + ' (not found)'))) : h('span', { class: 'muted' }, 'no linked event'), ' ')))))))) : muted('No statement passed the checks.')));
    out.append(h('div', { class: 'ev-grid' }, card('Investigative questions', list(r.questions, 'The model listed none.')), card('Evidence gaps (according to the model)', list(r.evidence_gaps, 'The model listed none.'))));
    out.append(h('div', { class: 'ev-grid' }, card('Plausible benign explanations', list(r.benign_explanations)), card('What the model could not conclude', h('p', { class: 'small' }, r.uncertainty || 'Not stated.'), r.impact ? h('p', { class: 'small' }, h('b', {}, 'Possible impact if real: '), r.impact) : null)));
    out.append(card('ATT&CK stage', h('div', {}, badge(r.stage.supported_by_rules ? 'b-ok' : 'b-medium', `AI view: ${r.stage.suggested}`), ' ', r.stage.note), h('h4', {}, 'Techniques mapped by the detection rules'), r.mitre_from_rules.length ? h('ul', { class: 'plain' }, r.mitre_from_rules.map((m) => h('li', {}, h('a', { href: m.url, target: '_blank', rel: 'noopener noreferrer' }, m.id), h('span', { class: 'muted small' }, ' · ' + m.source)))) : muted('No rule of this incident carries an ATT&CK technique.')));
    out.append(card('Suggested defensive next steps', h('dl', { class: 'kv' }, ...[['Investigate', r.next_steps.investigate], ['Consider containing (authorised analyst only)', r.next_steps.contain], ['Remediate', r.next_steps.remediate], ['Verify first', r.next_steps.verify]].flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, list(v, 'None.'))])), muted('Model suggestions for a person to weigh. This system performs none of them. Sources for the techniques are the links above; the model gives no other source.')));
    if (a.withheld.length) out.append(h('details', { class: 'panel' }, h('summary', {}, `${a.withheld.length} statement${a.withheld.length === 1 ? '' : 's'} withheld by the page's checks`), h('div', {}, muted('The model wrote these and they are not shown: they cited nothing of this incident, claimed an attack outcome or a response, named an address or host that is not in the incident, or read as an action.'), table([{ label: 'Where', key: 'where' }, { label: 'Why it was withheld', key: 'reason' }], a.withheld))));
    if ((a.engine_warnings || []).length) out.append(card('Checks raised by the AI service', list(a.engine_warnings)));
  }
  out.append(h('details', { class: 'panel' }, h('summary', {}, `Analysis history (${a.history.length})`), h('div', {}, a.history.length ? table([{ label: 'When', render: (x) => when(x.ts) }, { label: 'Status', render: (x) => badge(I.AI_STATUS_TONE[x.status] || 'b-muted', x.status) }, { label: 'Model', key: 'model' }, { label: 'Duration', render: (x) => (x.duration_ms ? `${(x.duration_ms / 1000).toFixed(1)} s` : '') }, { label: 'Error', key: 'error' }], a.history) : muted('No analysis has been written yet.'))));
  return out;
}

// ------------------------------------------------------------------ recommended actions and the analyst workflow
function actionsView(d, c, ui, reload) {
  const w = d.workflow; const hd = d.header; const out = h('div', {}); const can = hd.can.triage;
  out.append(notice(d.safety));
  const btn = (action, label, cls) => (w.available[action] ? h('button', { class: cls || '', onclick: () => actionDialog(action, hd, reload, d) }, label || I.ACTION_LABEL[action]) : null);
  out.append(card('Analyst workflow', can ? h('div', { class: 'row', style: { gap: '6px', flexWrap: 'wrap' } }, btn('acknowledge', null, 'primary'), btn('review'), btn('assign'), btn('set_due'), btn('escalate'), btn('resolve'), btn('dismiss', null, 'danger'), btn('reopen'), btn('note')) : muted('Your role is read-only for incidents; ask an analyst or admin.'),
    h('dl', { class: 'kv' }, ...[['Status', hd.status], ['Owner', w.owner.assignee || 'unassigned'], ['Due', w.owner.due_ts ? `${when(w.owner.due_ts)}${w.owner.overdue ? ' · OVERDUE' : ''}` : 'not set'], ['Acknowledged', w.acknowledged ? `by ${w.acknowledged.by}, ${when(w.acknowledged.ts)}` : 'not yet']].flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)]))));
  out.append(card('Analyst conclusion', muted('A conclusion is a statement by a person. It is never made by the system or the AI, and it is kept with your name, the time and the evidence it was made against.'),
    w.conclusion ? h('div', {}, badge(w.conclusion.value === 'attack_confirmed' ? 'b-critical' : ['benign', 'false_positive'].includes(w.conclusion.value) ? 'b-ok' : 'b-medium', w.conclusion.label), ` by ${w.conclusion.by} (${w.conclusion.role}), ${when(w.conclusion.ts)}`, w.conclusion.note ? h('p', {}, w.conclusion.note) : null, muted(I.snapshotNote(w.conclusion.snapshot, d.snapshot_now))) : muted('No conclusion has been recorded.'),
    can ? h('div', { class: 'row', style: { gap: '6px', flexWrap: 'wrap', marginTop: '8px' } }, ['suspicious', 'benign', 'attack_confirmed', 'false_positive', 'undetermined'].map((k) => h('button', { class: k === 'attack_confirmed' ? 'danger' : '', onclick: () => actionDialog('conclude', hd, reload, d, k) }, I.CONCLUSION_LABEL[k]))) : null));
  out.append(h('div', { class: 'ev-grid' }, card('Recommended next steps (rule-based, generic)', d.recommended.generic ? h('dl', { class: 'kv' }, ...[['Investigate', d.recommended.generic.investigate], ['Consider containing (authorised analyst only)', d.recommended.generic.contain], ['Remediate', d.recommended.generic.remediate], ['Verify before any disruptive action', d.recommended.generic.verify_before_disruptive_action]].flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, list(v, 'None.'))])) : muted('No guidance is stored.'), muted(d.recommended.note)),
    card('Response actions linked to this incident', d.response_actions.length ? table([{ label: 'Action', render: (x) => `${x.action} ${x.target}` }, { label: 'Status', key: 'status' }, { label: 'Requested by', key: 'requested_by' }, { label: 'Reason', key: 'reason' }, { label: 'Outcome', render: (x) => x.outcome_note || '' }], d.response_actions) : muted('None. A response action is requested on the Response Actions page with a reason and needs a second person\'s approval.'), d.response_note ? muted(d.response_note) : null, link(d.response_page, 'Open Response Actions'))));
  out.append(card(`Investigation notes (${d.notes.length})`, d.notes.length ? h('ul', { class: 'plain' }, d.notes.map((n) => h('li', {}, h('b', {}, n.user), h('span', { class: 'muted small' }, ` (${n.role}) ${when(n.ts)}`), h('div', {}, n.text)))) : muted('No note yet.'), can ? h('button', { onclick: () => actionDialog('note', hd, reload, d) }, 'Add a note') : null));
  out.append(card('Audit trail: who changed what and when', d.history.length ? table([{ label: 'When', render: (x) => when(x.ts) }, { label: 'Who', render: (x) => `${x.user} (${x.role})` }, { label: 'Action', render: (x) => x.label }, { label: 'Status', render: (x) => (x.to_status ? `${x.from_status} → ${x.to_status}` : '') }, { label: 'Detail and note', render: (x) => h('div', { class: 'small' }, [x.reason && `reason: ${x.reason}`, x.detail, x.note].filter(Boolean).join(' · '), x.snapshot ? h('div', { class: 'muted' }, I.snapshotNote(x.snapshot, d.snapshot_now)) : null) }], d.history) : muted('No analyst action has been recorded.'), muted('The trail is append-only: nothing is edited or deleted, and the system\'s own assessment is never overwritten by an analyst action.')));
  return out;
}

/** one dialog for every analyst action: says what it will do, asks for what the server requires, and records it in the audit trail */
function actionDialog(action, hd, reload, d, preset) {
  modal(action === 'conclude' && preset ? I.CONCLUSION_LABEL[preset] : I.ACTION_LABEL[action], (b, close) => {
    const err = h('div', { class: 'err', role: 'alert' }); const kids = []; const input = { conclusion: preset || '' };
    const note = h('textarea', { rows: 3, 'aria-label': 'Note', placeholder: action === 'conclude' ? 'What supports this conclusion?' : action === 'resolve' ? 'What was found and done, and by whom' : 'Note' });
    if (action === 'conclude') {
      const sel = h('select', { 'aria-label': 'Conclusion', onchange: (e) => { input.conclusion = e.target.value; sync(); } }, Object.entries(I.CONCLUSION_LABEL).map(([v, l]) => h('option', { value: v, selected: v === input.conclusion }, l)));
      if (!input.conclusion) input.conclusion = 'suspicious'; sel.value = input.conclusion; kids.push(h('label', { class: 'fl' }, 'Conclusion', sel));
    }
    const confirm = h('input', { type: 'checkbox', 'aria-label': 'Confirm this is my conclusion' }); const confirmRow = h('label', { class: 'row small', hidden: true }, confirm, 'I confirm this is my own conclusion, based on evidence I reviewed. It is not a system finding or an AI decision.');
    const sync = () => { confirmRow.hidden = !(action === 'conclude' && input.conclusion === 'attack_confirmed'); }; sync();
    let reason = null; if (action === 'dismiss') { reason = h('select', { 'aria-label': 'Reason' }, I.DISMISS_REASONS.map(([v, l]) => h('option', { value: v }, l))); kids.push(h('label', { class: 'fl' }, 'Reason', reason)); }
    let assignee = null; if (action === 'assign') { assignee = h('select', { 'aria-label': 'Owner' }, [h('option', { value: '' }, '(unassigned)')]); kids.push(h('label', { class: 'fl' }, 'Owner', assignee), muted('Only enabled console accounts with the analyst role or higher can own an incident.'));
      api('/incidents-assignees').then((r) => { for (const a of r.assignees || []) assignee.append(h('option', { value: a.name || a, selected: (a.name || a) === hd.assignee }, a.name ? `${a.name} (${a.role})` : a)); }).catch(() => { err.textContent = 'The list of people could not be loaded.'; }); }
    let due = null; if (action === 'set_due') { due = h('input', { type: 'datetime-local', 'aria-label': 'Due' }); kids.push(h('label', { class: 'fl' }, 'Due', due)); }
    const go = h('button', { class: 'primary' }, 'Record in the audit trail');
    go.addEventListener('click', async () => {
      err.textContent = ''; const inp = { ...input, note: note.value, confirm: confirm.checked, reason: reason && reason.value, assignee: assignee && assignee.value, due_ts: due && due.value ? new Date(due.value).toISOString() : '' };
      const problem = I.actionProblem(action, inp); if (problem) { err.textContent = problem; return; }
      go.disabled = true;
      try { await api(`/incidents/${encodeURIComponent(hd.incident_id)}/actions`, { method: 'POST', body: I.actionBody(action, inp) }); close(); toast('Recorded in the audit trail'); reload(); } catch (e) { err.textContent = e.message; go.disabled = false; }
    });
    b.append(h('div', { class: 'notice' }, I.ACTION_HELP[action] || 'This is recorded in the audit trail with your name and the time.'), ...kids, ['assign', 'set_due', 'review', 'acknowledge', 'reopen'].includes(action) ? h('label', { class: 'fl' }, 'Note (optional)', note) : h('label', { class: 'fl' }, 'Note (required)', note), confirmRow, err, h('div', { class: 'row' }, go, h('button', { onclick: close }, 'Cancel')));
  });
}

// ------------------------------------------------------------------ raw events
function eventsView(d, c, ui) {
  return h('div', {}, notice(d.sanitised), d.missing_total ? notice(`${d.missing_total} linked event${d.missing_total === 1 ? '' : 's'} could not be found: ${d.missing.slice(0, 6).join(', ')}${d.missing_total > 6 ? ', …' : ''}.`, true) : null,
    d.events.length ? d.events.map((e) => h('details', { class: 'panel' }, h('summary', {}, `${when(e.ts)} · ${e.family} · ${e.hostname || '—'} · `, h('span', { class: 'mono' }, e.event_id)), h('div', {}, h('p', {}, e.message), h('dl', { class: 'kv' }, ...[['User', e.user], ['Source', e.src_ip], ['Process', e.process], ['Rule', e.rule_id], ['Severity', e.severity]].flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v || h('span', { class: 'muted' }, 'not recorded'))])), h('h4', {}, 'Decoded fields'), pre(e.data), e.raw ? h('div', {}, h('h4', {}, 'Raw log line (sanitised)'), h('pre', { class: 'mono small', style: { whiteSpace: 'pre-wrap', maxHeight: '200px', overflow: 'auto' } }, e.raw)) : null, link(e.href, 'Open the stored record'))))
      : empty('No raw event is available for this incident.', 'Either no alert links an event id, or the events are outside retention.'),
    d.total > d.limit ? h('div', { class: 'row' }, d.offset > 0 ? link(I.incidentHref(c.id, 'events', { offset: Math.max(0, d.offset - d.limit) }), '← Newer') : null, d.offset + d.limit < d.total ? link(I.incidentHref(c.id, 'events', { offset: d.offset + d.limit }), 'Older →') : null, muted(`${d.offset + 1}–${Math.min(d.total, d.offset + d.limit)} of ${d.total}`)) : null);
}
