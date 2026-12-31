// MITRE ATT&CK: the mapping, coverage and unmapped views added to the existing page (whose charts and matrix stay in app.js as the Overview tab).
import { h, api, table, empty, section } from './lib.js';
import * as K from './attack.js';
import { badge, sevBadge, confidenceTag, relBadge, statusBadge, card, muted, listOf, when, hostTag } from './labels.js';
import { safeLink } from './recommendations.js';

const PAGE = 100;
const query = (f, extra = {}) => new URLSearchParams(Object.entries({ range: ['24h', '7d', '30d'].includes(f.range) ? f.range : '7d', asset: f.asset, demo: f.demo, ...extra }).filter(([, v]) => v)).toString();
const versionNote = (a) => h('div', { class: 'ow-version' }, badge(a.version ? 'b-low' : 'b-medium', a.version ? `ATT&CK ${a.version}` : 'ATT&CK version not recorded'), h('span', { class: 'muted small' }, a.note));
const dataNotes = (cov) => { const bad = (cov || []).filter((c) => c.state !== 'ok'); return bad.length ? h('div', { class: 'notice rc-warn', role: 'status' }, `Not all data could be read: ${bad.map((c) => `${c.label} (${c.detail})`).join('; ')}`) : null; };
const rangeNote = (f) => (['24h', '7d', '30d'].includes(f.range) ? null : muted('This view supports 24 hours, 7 days and 30 days; 7 days is shown.'));
const sel = (label, key, options, f, ui) => h('label', {}, label, h('select', { 'aria-label': label, onchange: (e) => ui.setF({ [key]: e.target.value }) }, options.map(([v, l]) => h('option', { value: v, selected: (f[key] || '') === v }, l))));
const techLink = (t, f, ui) => h('a', { href: ui.href('mitre', { tab: 'techniques', technique: t.id, range: f.range, asset: f.asset, demo: f.demo }) }, h('span', { class: 'mono' }, t.id), ' ', t.name || '(not in the bundled map)');

export function attackView(f, ui) {
  const tab = K.tabOf(f); const body = h('div', {});
  const id = K.techniqueId(f.technique);
  if (tab === 'techniques' && id) section(body, () => api(`/attack/technique?${query(f, { id })}`), (d) => technique(d, f, ui), 'No data.', 'Reading the records behind this technique…');
  else if (tab === 'coverage') section(body, () => api(`/attack/coverage?${query(f)}`), (d) => coverage(d, f, ui), 'No data.', 'Comparing detections with the telemetry that arrives…');
  else section(body, () => api(`/attack?${query(f)}`), (d) => (tab === 'unmapped' ? unmapped(d, f) : techniques(d, f, ui)), 'No data.', 'Reading alerts, incidents, anomalies and response actions…');
  return body;
}

function techniques(d, f, ui) {
  const list = K.nest(K.filterTechniques(d.techniques, f));
  return h('div', { class: 'rc' }, versionNote(d.attack), rangeNote(f), dataNotes(d.coverage), h('div', { class: 'notice', role: 'note' }, K.NOT_PROOF),
    muted(`${d.totals.techniques} technique(s) and ${d.totals.sub_techniques} sub-technique(s) observed across ${d.totals.tactics} tactic(s) and ${d.totals.hosts} host(s). ${d.totals.unmapped} record group(s) are unmapped.`),
    h('div', { class: 'rc-filters', role: 'search', 'aria-label': 'Technique filters' }, sel('Tactic', 'tactic', [['', 'Any tactic'], ...K.tacticsOf(d.techniques).map((t) => [t, t])], f, ui), sel('Mapping', 'relation', [['', 'Direct or inferred'], ['direct', 'Direct'], ['inferred', 'Inferred']], f, ui), sel('Severity', 'severity', [['', 'Any severity'], ...['critical', 'high', 'medium', 'low'].map((s) => [s, s])], f, ui)),
    card('Observed techniques', list.length ? table([
      { label: 'Technique', cls: 'wide', render: (t) => h('div', { class: t.sub ? 'at-sub' : '' }, techLink(t, f, ui), t.sub && t.parent_name ? muted('sub-technique of ' + t.parent_name) : null) }, { label: 'Tactics', render: (t) => t.tactics.join(', ') || 'Unknown' },
      { label: 'Severity', render: (t) => sevBadge(t.severity) }, { label: 'Mapping', render: (t) => h('div', {}, relBadge(t.relation), ' ', confidenceTag(t.confidence)) },
      { label: 'Evidence', render: (t) => [t.by_source.alerts ? `${t.alerts} alert(s)` : '', t.by_source.incidents ? `${t.by_source.incidents} incident(s)` : '', t.by_source.ueba ? `${t.by_source.ueba} anomaly` : '', t.by_source.response ? `${t.by_source.response} response action(s)` : ''].filter(Boolean).join(', ') },
      { label: 'Open', render: (t) => String(t.open) }, { label: 'Affected hosts', cls: 'wide', render: (t) => h('div', {}, t.hosts.slice(0, 4).map((x) => hostTag(x, safeLink)), t.hosts.length > 4 ? muted(`+${t.hosts.length - 4} more`) : null) }, { label: 'Latest', render: (t) => when(t.last_ts) }], list)
      : empty(d.techniques.length ? 'No technique matches these filters' : 'No technique was observed in the stored records', d.techniques.length ? 'Clear the filters.' : 'This does not show that nothing happened. See Coverage for what can be detected here.')),
    d.response_only.length ? muted(`Linked only to response activity (not observed behaviour): ${d.response_only.map((t) => t.id).join(', ')}`) : null);
}

function technique(d, f, ui) {
  const t = d.technique; const [stateLabel, stateHelp] = d.coverage_labels[d.coverage_state] || ['Unknown', ''];
  return h('div', { class: 'rc' }, h('a', { href: ui.href('mitre', { tab: 'techniques', range: f.range, asset: f.asset, demo: f.demo }) }, '← All observed techniques'), versionNote(d.attack), dataNotes(d.coverage),
    h('header', { class: 'rc-head' }, h('div', { class: 'rc-badges' }, t.observed ? sevBadge(t.severity) : null, relBadge(t.relation), t.observed ? confidenceTag(t.confidence) : null, badge(K.stateTone(d.coverage_state), stateLabel, stateHelp)),
      h('h2', {}, `${t.id} ${t.name || '(not in the bundled map)'}`), muted([t.parent ? `Sub-technique of ${t.parent} ${t.parent_name}` : '', t.tactics.length ? 'Tactics: ' + t.tactics.join(', ') : 'Tactics unknown'].filter(Boolean).join(' · ')),
      t.url ? h('a', { href: t.url, target: '_blank', rel: 'noopener noreferrer' }, 'Description on attack.mitre.org (external)') : null),
    d.sub_techniques.length ? card('Sub-techniques with records', h('ul', { class: 'rc-list' }, d.sub_techniques.map((s) => h('li', {}, techLink(s, f, ui))))) : null,
    card('Supporting evidence', muted(`${d.evidence_total} record(s). Each says why it is mapped here.`), d.evidence.length ? h('ol', { class: 'rc-cards' }, d.evidence.slice(0, PAGE).map((i) => h('li', { class: 'rc-card rc-sev-' + (i.severity || 'low') },
      h('div', { class: 'rc-badges' }, i.severity ? sevBadge(i.severity) : null, relBadge(i.relation), confidenceTag(i.confidence), h('span', { class: 'tag' }, i.source === 'response' ? 'response activity' : i.source === 'ueba' ? 'anomaly' : i.source), statusBadge(i.status, i.open)),
      h('h4', {}, i.title), h('p', {}, i.summary), muted(`Rule or action: ${i.rule || 'not recorded'} · first ${i.first_ts ? i.first_ts.replace('T', ' ').slice(0, 16) + ' UTC' : 'not recorded'}`), muted(['Latest: ', when(i.last_ts)]), muted('Why: ' + i.why),
      h('div', { class: 'rc-hosts' }, i.hosts.map((x) => hostTag(x, safeLink))), h('div', { class: 'row ow-links' }, i.links.map((l) => h('a', { href: safeLink(l.href) }, l.label)))))) : empty('No record in this range is mapped to this technique', 'That does not mean it did not happen.'), d.evidence.length > PAGE ? muted(`The first ${PAGE} are shown.`) : null),
    card('Detections that name this technique', d.detections.length ? table([{ label: 'Detection', cls: 'wide', render: (x) => h('div', {}, x.name, muted(x.id)) }, { label: 'Kind', key: 'kind' }, { label: 'Telemetry it needs', cls: 'wide', render: (x) => x.telemetry.map((k) => `${k.key.replace(/_/g, ' ')}: ${k.state === 'receiving' ? 'received' : k.state === 'none' ? 'not received' : k.state === 'unconfirmed' ? 'specific log source unconfirmed' : 'unknown'}`).join('; ') }], d.detections) : muted('None. Nothing in this platform detects this technique by itself.'), d.detections_total > d.detections.length ? muted(`${d.detections.length} of ${d.detections_total} are listed.`) : null));
}

function coverage(d, f, ui) {
  let limit = PAGE; const listBox = h('div', {});
  const chosen = { state: f.state || '', tactic: f.tactic || '', q: f.q || '' };
  const draw = () => { const rows = K.filterTechniques(d.techniques, chosen); listBox.replaceChildren(...[muted(`${rows.length} of ${d.techniques.length} techniques and sub-techniques.`), rows.length ? table([{ label: 'Technique', cls: 'wide', render: (t) => techLink(t, f, ui) }, { label: 'Tactics', render: (t) => t.tactics.join(', ') }, { label: 'Coverage', render: (t) => badge(K.stateTone(t.state), d.states[t.state][0], d.states[t.state][1]) }, { label: 'Detections', render: (t) => String(t.detections) }], rows.slice(0, limit)) : empty('Nothing matches', 'Change the filters.'), rows.length > limit ? h('button', { type: 'button', onclick: () => { limit += PAGE * 2; draw(); } }, 'Show more') : null].filter(Boolean)); };
  const search = h('input', { type: 'search', 'aria-label': 'Search techniques', placeholder: 'ID or name', value: chosen.q, oninput: (e) => { chosen.q = e.target.value; limit = PAGE; draw(); } });
  draw();
  return h('div', { class: 'rc' }, versionNote(d.attack), rangeNote(f), dataNotes(d.data), h('div', { class: 'notice', role: 'note' }, K.NOT_PROOF),
    h('div', { class: 'rc-tiles at-tiles', role: 'group', 'aria-label': 'Coverage states' }, Object.entries(d.states).map(([k, v]) => h('button', { type: 'button', class: 'rc-tile', title: v[1], 'aria-pressed': chosen.state === k ? 'true' : 'false', onclick: () => ui.setF({ state: chosen.state === k ? '' : k }) }, h('span', { class: 'rc-tile-n' }, String(d.totals[k])), h('span', {}, v[0])))),
    card('What this view cannot tell', listOf([...d.limits, ...Object.values(d.states).map((v) => `${v[0]}: ${v[1]}`)], '')),
    card('Coverage by technique', h('div', { class: 'rc-filters' }, sel('Tactic', 'tactic', [['', 'Any tactic'], ...K.tacticsOf(d.techniques).map((t) => [t, t])], f, ui), h('label', {}, 'Search', search)), listBox));
}

function unmapped(d, f) {
  return h('div', { class: 'rc' }, versionNote(d.attack), rangeNote(f), dataNotes(d.coverage), h('div', { class: 'notice', role: 'note' }, 'These records name no technique, and none is guessed for them. Unmapped does not mean harmless.'),
    card(`Unmapped records (${d.totals.unmapped} groups)`, d.unmapped.length ? table([{ label: 'Severity', render: (u) => sevBadge(u.severity) }, { label: 'Source', render: (u) => (u.source === 'response' ? 'response activity' : u.source) }, { label: 'Record', cls: 'wide', render: (u) => h('div', {}, h('a', { href: safeLink((u.links[u.links.length - 1] || {}).href) }, u.title), muted(u.summary)) },
      { label: 'Hosts', render: (u) => h('div', {}, u.hosts.slice(0, 3).map((x) => hostTag(x, safeLink))) }, { label: 'Why unmapped', cls: 'wide', key: 'why' }, { label: 'Latest', render: (u) => when(u.last_ts) }], d.unmapped) : empty('Nothing unmapped in the records that were read'), d.totals.unmapped > d.unmapped.length ? muted(`${d.unmapped.length} are listed.`) : null));
}
