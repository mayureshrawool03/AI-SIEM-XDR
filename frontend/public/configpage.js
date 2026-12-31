// Configuration findings: platform filters, coverage, the list, and one finding on a full page with its evidence, plan, official sources and optional AI suggestions.
import { h, api, table, empty, section, ftime } from './lib.js';
import { badge, sevBadge, card, muted, listOf, when } from './labels.js';
import { guidancePanel } from './guidancepanel.js';
import { planCard, sourcesCard, safeLink } from './planview.js';
import * as C from './config.js';

const stateBadge = (x) => { const [tone, label] = C.stateInfo(x.state); return badge(tone, x.state_label || label, x.state_text); };
const resourceText = (r) => (r.kind === 'Host' ? r.name : `${r.kind} ${r.namespace ? r.namespace + '/' : ''}${r.name}`);

/** the platform tabs, what data each platform really sends, and the findings. ui: setF, href */
export function findingsPanel(f, ui) {
  const filters = C.filtersOf(f); const body = h('div', {});
  section(body, () => api('/config/findings?' + C.apiQuery(filters)), (d) => {
    const tabs = h('div', { class: 'tabs', role: 'tablist', 'aria-label': 'Platform' }, C.PLATFORMS.map(([v, l]) => h('button', { role: 'tab', type: 'button', 'aria-selected': filters.platform === v ? 'true' : 'false', onclick: () => ui.setF({ platform: v, check: '' }) }, l)));
    const coverage = h('div', { class: 'rm-coverage' }, d.coverage.platforms.filter((p) => C.covers(filters.platform, p.platform)).map((p) => { const [tone, label] = C.coverageInfo(p.state);
      return h('div', { class: 'rm-cov-item' }, h('b', {}, p.label), ' ', badge(tone, label), muted(p.text), p.last ? muted(`${p.resources} ${p.platform === 'linux' || p.platform === 'windows' ? 'server(s)' : 'resource(s)'}, newest `, when(p.last)) : null, p.results && p.last ? muted(`Latest results: ${p.results.fail} fail, ${p.results.pass} pass, ${p.results.not_evaluated} not evaluated`) : null); }));
    const hosts = C.covers(filters.platform, 'linux') ? C.hostsView(d.coverage.server_hosts) : { warning: '', summary: '', lines: [] };
    const pick = (label, key, options) => h('label', {}, label, h('select', { 'aria-label': label, onchange: (e) => ui.setF({ [key]: e.target.value }) }, options.map(([v, l]) => h('option', { value: v, selected: filters[key] === v }, l))));
    return h('div', {}, tabs, d.notes.map((n) => h('div', { class: 'notice rc-warn' }, n)), coverage,
      hosts.warning ? h('div', { class: 'notice rc-warn' }, hosts.warning) : null,
      hosts.summary ? h('details', {}, h('summary', {}, hosts.summary), listOf(hosts.lines, '')) : null,
      h('div', { class: 'rc-filters' }, pick('Finding state', 'state', [['', 'Any state'], ...Object.entries(d.states).map(([k, v]) => [k, `${v.label} (${d.counts[k]})`])]),
        filters.check ? h('button', { type: 'button', class: 'lnk', onclick: () => ui.setF({ check: '' }) }, `Only check ${filters.check}: show all`) : null),
      d.rows.length ? h('div', {}, table([
        { label: 'Severity', render: (x) => sevBadge(x.severity) }, { label: 'State', render: stateBadge },
        { label: 'Finding', cls: 'wide', render: (x) => h('div', {}, h('a', { href: safeLink(ui.href('sca', { finding: x.id, platform: filters.platform })) }, x.title), muted(`${x.check_id} · ${x.platform_label}`)) },
        { label: 'Resource', cls: 'wide', render: (x) => h('div', {}, resourceText(x.resource), muted(x.resource.cluster ? 'cluster ' + x.resource.cluster : x.host ? 'host ' + x.host : '')) },
        { label: 'Observed', render: (x) => x.observed }, { label: 'Expected', render: (x) => x.expected }, { label: 'Last failed', render: (x) => ftime(x.last_failed) }], d.rows),
        d.total > d.rows.length ? muted(`The first ${d.rows.length} of ${d.total} are listed: narrow the filters.`) : null)
        : empty('No configuration finding matches', 'This does not show that anything is configured securely: check above which platforms send data.'));
  }, 'No data.', 'Reading configuration findings and later scans…');
  return card('Findings by resource', body);
}

export function configFindingPage(f, ui) {
  const id = /^CFG-[0-9a-f]{20}$/.test(f.finding || '') ? f.finding : ''; const body = h('div', {});
  const out = h('div', { class: 'rc rc-detail rm' }, h('a', { href: safeLink(ui.href('sca', { platform: f.platform })) }, '← Configuration assessment'), ui.header('Configuration finding', 'What the scan saw, what was expected, and how to fix and verify it. KAVACH changes nothing.'), body);
  if (!id) { body.append(empty('No finding is selected', 'Open a finding from Configuration assessment.')); return out; }
  const run = section(body, () => api('/config/finding?id=' + id), (d) => view(d, () => run()), 'No data.', 'Reading the finding, later scans and stored sources…');
  return out;
}

function view(d, reload) {
  const x = d.finding; const send = (what) => (extra) => api('/config/finding/' + what, { method: 'POST', body: { id: x.id, ...extra } });
  const head = h('header', { class: 'rc-head' }, h('div', { class: 'rc-badges' }, sevBadge(x.severity), stateBadge(x), badge('b-muted', x.platform_label), x.synthetic ? badge('b-muted', 'demo data') : null),
    h('h2', {}, x.title), h('div', { class: x.state === 'verified_fixed' ? 'notice' : 'notice rc-warn', role: 'status' }, x.state_text),
    h('dl', { class: 'kv' }, [['Check', x.check_id], ['Severity', x.severity], ['Resource', `${resourceText(x.resource)}${x.resource.cluster ? ' in cluster ' + x.resource.cluster : ''}`], ['Reporting host', x.asset_id && x.host ? h('a', { class: 'tag', href: safeLink('#/assets?asset=' + encodeURIComponent(x.asset_id)) }, x.host) : 'Not recorded'],
      ['Operating system and version', x.os.name ? `${x.os.name}${x.os.verified ? ' (from the configuration scan)' : ' (host inventory of the reporting host)'}` : 'Not recorded'], ['Setting', x.setting || 'Not defined'], ['Observed when it failed', h('b', {}, x.observed)], ['Expected', h('b', {}, x.expected)],
      ['Evidence', x.evidence], ['First recorded failure', when(x.first_seen)], ['Latest failure', when(x.last_failed)], ['Latest observation', x.last_observed ? when(x.last_observed) : 'Not recorded'], x.benchmark_ref ? ['Reference stored with the check', `${x.benchmark_ref} (not retrieved or verified)`] : null].filter(Boolean).flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)])),
    h('div', { class: 'row ow-links' }, d.links.map((l) => h('a', { href: safeLink(l.href) }, l.label))));
  const facts = card('Verified product data', muted('Each line restates a stored record. The numbers are what the plan and the AI suggestions cite.'),
    table([{ label: 'Ref', cls: 'nw', render: (r) => h('span', { class: 'mono' }, r.ref) }, { label: 'What', cls: 'nw', key: 'label' }, { label: 'Value', cls: 'wide', key: 'value' }], d.facts),
    h('div', { class: 'rc-unknown' }, h('h4', {}, 'Uncertain or missing: verify before acting'), listOf(d.unknown, 'Nothing further is listed.')));
  const io = { ask: (b) => send('ai')(b || {}), job: () => api('/config/finding/ai-job?id=' + x.id), cancel: () => send('ai-cancel')({}), feedback: send('feedback') };
  return h('div', {}, head, facts, planCard(d.plan, d, { mark: (step, state) => send('step')({ step, state }) }, reload), sourcesCard(d.sources, d, { retrieve: () => send('sources')({}) }, reload), guidancePanel('/config/finding/' + x.id, d, reload, io));
}
