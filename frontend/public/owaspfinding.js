// One OWASP finding with everything stored about it. Used by the OWASP page and by the alert drawer. Read-only; every value is shown as text, never as markup.
import { h, table, ftimeFull } from './lib.js';
import * as O from './owasp.js';
import { safeLink } from './recommendations.js';

const badge = (tone, text, title) => h('span', { class: 'badge ' + tone, title: title || null }, text);
const muted = (text) => h('div', { class: 'muted small' }, text);
const card = (title, ...kids) => h('div', { class: 'panel' }, h('h3', {}, title), h('div', {}, ...kids));
const list = (items, none) => (items.length ? h('ul', { class: 'rc-list' }, items.map((x) => h('li', {}, x))) : muted(none));
const when = (iso) => (iso ? ftimeFull(iso) : 'Not recorded');                       // the full form names the time zone
const inside = (href, text) => h('a', { href: safeLink(href) }, text);
// addresses outside the console: only plain web addresses, which the API already checked
const outside = (url, text) => (/^https?:\/\//.test(url || '') ? h('a', { href: url, target: '_blank', rel: 'noopener noreferrer' }, `${text} (opens a new site)`) : h('span', {}, text));
const pairs = (rows) => h('dl', { class: 'kv' }, rows.filter(Boolean).flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)]));

export function findingView(x) {
  const unavailable = (what) => x.unavailable.includes(what);
  const head = h('header', { class: 'rc-head' },
    h('div', { class: 'rc-badges' }, badge('b-' + x.severity, x.severity), badge(x.relation === 'direct' ? 'b-low' : 'rc-hypo', O.relationInfo(x.relation).label, O.relationInfo(x.relation).help), badge(x.open ? 'b-medium' : 'b-muted', O.triageLabel(x.status)), x.stale ? badge('b-high', 'stale data') : null),
    h('h2', {}, x.title),
    pairs([['Finding ID', h('span', { class: 'mono' }, x.finding_id)],
      ['Alert IDs', x.alerts.length ? h('div', {}, x.alerts.slice(0, 5).map((a) => h('div', {}, inside(a.href, a.alert_id))), x.alerts_total > Math.min(5, x.alerts.length) ? muted(`${x.alerts_total} in all; see the alert records below`) : null)
        : unavailable('the alert records') ? 'Unavailable: the alert records could not be read' : 'None: this finding is not made of alert records'],
      ['OWASP category', h('span', {}, `${x.category.code} ${x.category.name} · `, outside(x.category.url, 'OWASP description'))],
      ['Severity', `${x.severity}. ${x.severity_basis}`],
      ['Status', `${O.triageLabel(x.status)}${x.status_text ? ` (${x.status_text})` : ''}`],
      ['Host or asset', x.hosts.length ? h('div', {}, x.hosts.map((a) => (a.id ? h('a', { class: 'tag', href: safeLink('#/assets?asset=' + encodeURIComponent(a.id)) }, a.name) : h('span', { class: 'tag', title: 'Not a monitored host' }, a.name)))) : 'Not recorded'],
      ['First observed', when(x.first_ts)], ['Latest observed', when(x.last_ts)],
      x.count === null ? null : ['Count', `${x.count_label}: ${x.count} (window ${when(x.window.from)} to ${when(x.window.to)})`]]),
    x.stale ? h('div', { class: 'notice rc-warn', role: 'status' }, `Stale: the newest data behind this finding is from ${when(x.observed_ts)}. Confirm the current state before acting.`) : null,
    x.unavailable.length ? h('div', { class: 'notice state err', role: 'alert' }, `Unavailable, because it could not be read: ${x.unavailable.join(', ')}. The matching parts below are incomplete.`) : null);

  const why = card('Why this was raised',
    pairs([['Detection', x.rule ? h('span', {}, h('span', { class: 'mono' }, x.rule.id), ` ${x.rule.name}`, x.rule.level === null ? '' : ` (level ${x.rule.level})`) : 'Not recorded'], x.rule && x.rule.definition ? ['Rule definition', x.rule.definition] : null]),
    h('p', {}, x.why || 'No explanation is recorded.'),
    pairs([['Mapping', `${O.relationInfo(x.relation).label} (${x.mapping.id}), confidence ${x.confidence}. Confidence is about the mapping, not a probability of harm.`], ['Basis of the mapping', x.mapping.basis]]),
    h('div', { class: 'rc-unknown' }, h('h4', {}, 'Attack success and exploitability'), h('p', {}, x.success)));

  const evidence = card('Supporting evidence',
    x.values.length ? pairs(x.values.map((v) => [v.label, v.value])) : muted('No source value is recorded.'),
    x.vulnerabilities.length ? table([
      { label: 'Vulnerability', render: (v) => h('div', {}, inside(v.href, v.cve), v.advisory ? h('div', { class: 'small' }, outside(v.advisory, 'NVD')) : null) },
      { label: 'Severity', render: (v) => h('div', {}, badge('b-' + v.severity, v.severity), muted(v.cvss === null ? 'CVSS not recorded' : 'CVSS ' + v.cvss.toFixed(1))) },
      { label: 'Package', render: (v) => v.package + (v.image ? ` in ${v.image}` : '') }, { label: 'Installed', render: (v) => v.installed || 'Not recorded' }, { label: 'Fixed in', render: (v) => v.fixed || 'Not listed' },
      { label: 'Status', render: (v) => v.status }, { label: 'Last seen', render: (v) => when(v.last_ts) }, { label: 'Feed', render: (v) => v.feed || 'Not recorded' }], x.vulnerabilities) : null,
    h('h4', {}, 'Records'), list(x.evidence.map((e) => h('div', {}, e.ts ? h('b', {}, when(e.ts) + ': ') : null, e.href ? inside(e.href, e.text) : e.text)), 'No evidence line is available.'));

  const side = (title, items, none) => h('div', { class: 'rc-group' }, h('h5', {}, `${title} (${items.length})`), items.length ? h('ul', { class: 'rc-entities' }, items.map((e) => h('li', {}, h('span', {}, e.name), (e.why || []).map(muted)))) : muted(none));
  const blast = card('Blast radius', h('div', { class: 'rc-two' },
    h('section', { class: 'rc-side rc-known' }, h('h4', {}, 'Known: named in the records'), side('Hosts', x.blast.known.hosts, 'No monitored host is named.'), side('Accounts', x.blast.known.users, 'No account is named.'), side('Source addresses', x.blast.known.sources, 'No source address is recorded.'), side('Other resources', x.blast.known.resources, 'None.')),
    h('section', { class: 'rc-side rc-potential' }, h('h4', {}, 'Potential impact (estimate, not evidence)'), x.blast.potential_note ? muted(x.blast.potential_note) : [side('Related hosts', x.blast.potential.hosts, 'No further connected host was found in the data checked. That does not prove there is none.'), side('Services on known hosts', x.blast.potential.services, 'None known.')])),
    x.blast.unknown.length ? h('div', { class: 'rc-unknown' }, h('h4', {}, 'What is unknown'), list(x.blast.unknown, '')) : null);

  const related = card('Related records',
    h('h4', {}, 'Alerts'), x.alerts.length ? table([{ label: 'Alert', render: (a) => inside(a.href, a.alert_id) }, { label: 'Time', render: (a) => when(a.ts) }, { label: 'Level', render: (a) => (a.level === null ? 'Not recorded' : String(a.level)) }, { label: 'Description', cls: 'wide', render: (a) => a.description }, { label: 'Status', render: (a) => (a.status ? O.triageLabel(a.status) : 'See the alert') }], x.alerts)
      : muted(unavailable('the alert records') ? 'Unavailable.' : 'No alert record belongs to this finding.'),
    h('h4', {}, 'Incidents'), unavailable('related incidents') ? muted('Unavailable.') : list(x.incidents.map((i) => h('span', {}, inside(i.href, `${i.incident_id}: ${i.title}`), ` (${i.severity})`)), 'No incident is linked in the stored records.'),
    h('h4', {}, 'Source events'), x.events.length ? h('div', {}, x.events.map((e) => h('div', { class: 'small mono' }, inside(e.href, e.id)))) : muted('No source event is linked.'));

  const next = card('What to do (advisory)', h('div', { class: 'rc-two' }, h('section', {}, h('h4', {}, 'Investigate'), list(x.investigate, 'No step is recorded.')), h('section', {}, h('h4', {}, 'Remediate'), list(x.remediate, 'No step is recorded.'))), muted(x.guidance_note),
    h('h4', {}, 'References'), list(x.references.map((r) => outside(r.url, r.label)), 'No authoritative reference is available.'),
    h('h4', {}, 'Links'), h('div', { class: 'row ow-links' }, x.links.map((l) => inside(l.href, l.label))));

  const gaps = card('Missing, stale or unverified', list([...x.missing, ...x.limits], 'Nothing is listed. This does not mean the data is complete.'), muted('What this product cannot see for this category: ' + x.category.not_visible));

  const slack = card('Slack delivery for this alert', x.deliveries === null ? muted('Unavailable: the delivery records could not be read.') : !x.deliveries.length ? muted('No Slack message is recorded for this finding.')
    : table([{ label: 'Queued', render: (d) => when(d.created_ts) }, { label: 'Severity', render: (d) => d.severity }, { label: 'Result', render: (d) => badge(d.status === 'sent' ? 'b-low' : ['dead', 'failed'].includes(d.status) ? 'b-critical' : 'b-medium', d.status === 'dead' ? 'failed, gave up' : d.status) },
      { label: 'Attempts', render: (d) => String(d.attempts) }, { label: 'Details', cls: 'wide', render: (d) => (d.status === 'sent' ? `Accepted by Slack ${when(d.sent_ts)}` : d.error || 'Not tried yet') }], x.deliveries));

  return h('div', { class: 'rc ow rc-detail' }, head, why, evidence, blast, related, next, gaps, slack);
}
