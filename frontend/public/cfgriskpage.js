// Server Configuration Risk: fleet summary, hosts, findings, checks that could not run, and one finding (or one host) on its own page. Everything is shown as text.
import { h, api, table, empty, section, ftime } from './lib.js';
import { badge, sevBadge, card, muted, listOf, when } from './labels.js';
import { guidancePanel } from './guidancepanel.js';
import { safeLink } from './recommendations.js';
import { sourcesCard } from './planview.js';
import * as C from './cfgrisk.js';

const levelBadge = (l) => { const [tone, label, help] = C.levelInfo(l); return badge(tone, label, help); };
const kindBadge = (x) => badge(C.kindTone(x.kind), x.kind_label);
const outside = (url, text) => (/^https:\/\//.test(url || '') ? h('a', { href: url, target: '_blank', rel: 'noopener noreferrer' }, text) : h('span', {}, text));
const scoreCell = (x) => (x.score === null ? h('span', { class: 'muted', title: 'No source has fresh evidence: not scored' }, 'not scored') : h('b', {}, String(x.score)));

/** ui: setF, href, header */
export function cfgRiskPage(f, ui) {
  if (C.idOk(f.finding)) return findingPage(f, ui);
  if (f.asset) return hostPage(f, ui);
  const filters = C.filtersOf(f); const body = h('div', {});
  const out = h('div', { class: 'rc' }, ui.header('Server Configuration Risk', 'A configuration risk assessment from stored evidence: confirmed misconfigurations, policy deviations and vulnerabilities, scored per host. It is not proof that a host can be exploited or has been compromised, and missing data is never read as safe or as vulnerable.'), body);
  section(body, () => api('/config-risk?' + C.apiQuery(filters)), (d) => overview(d, filters, ui), 'No data.', 'Reading configuration, port, vulnerability and agent evidence…');
  return out;
}

function pick(label, key, options, value, ui) { return h('label', {}, label, h('select', { 'aria-label': label, onchange: (e) => ui.setF({ [key]: e.target.value }) }, options.map(([v, l]) => h('option', { value: v, selected: v === value ? 'selected' : null }, l)))); }

function overview(d, filters, ui) {
  const fl = d.fleet; const link = (page, p) => safeLink(ui.href(page, p));
  const notes = d.notes.map((n) => h('div', { class: 'notice rc-warn' }, n));
  const stats = h('div', { class: 'stats' }, C.LEVELS.map(([k, tone, label]) => h('a', { class: 'stat t-' + (k === 'critical' ? 'crit' : k === 'high' ? 'high' : k === 'medium' ? 'med' : 'info'), href: link('config-risk', { ...filters, level: k }), title: C.levelInfo(k)[2] || label },
    h('div', { class: 'v' }, String(fl.levels[k] || 0)), h('div', { class: 'l' }, label))));
  const method = h('details', {}, h('summary', {}, 'How the score is calculated'), h('div', { class: 'notice', role: 'note' }, d.method.statement),
    listOf([`Scale: ${d.method.scale}`, `Formula: ${d.method.formula}`, `Severity points: ${Object.entries(d.method.severity_points).map(([k, v]) => `${k} ${v}`).join(', ')}.`,
      `Confidence factor: ${Object.entries(d.method.confidence_why).map(([k, v]) => `${d.kinds[k]}: ${v}`).join(' · ')}`, `Exploitability factor: ${Object.values(d.method.exploitability_why).join(' · ')}`,
      `Criticality factor: ${Object.entries(d.method.criticality).map(([k, v]) => `${k} x${v}`).join(', ')}. ${d.method.criticality_why}`,
      `Levels: ${d.method.levels.map(([n, m]) => `${n} from ${m}`).join(', ')}.`, d.method.not_counted, 'Several records of one underlying issue count once (for example every CVE of one package on one host).',
      `Method version ${d.method.version}. The same stored evidence always gives the same score; no AI model sets or changes it.`], ''));
  const top = card('Highest-priority findings', d.fleet.top_findings.length ? findingsTable(d.fleet.top_findings, ui, true) : empty('No open finding', 'This does not show that anything is secure: check coverage and "checks that could not run" below.'));
  const cats = card('Areas', muted('Only areas the platform has evidence for are checked. Each row names the evidence it uses.'), table([{ label: 'Area', key: 'label' }, { label: 'Evidence used', cls: 'wide', key: 'source' }, { label: 'Open findings', key: 'findings' }, { label: 'Hosts', key: 'hosts' },
    { label: '', render: (x) => h('a', { href: link('config-risk', { ...filters, category: x.id }) }, 'Filter') }], fl.categories), h('details', {}, h('summary', {}, 'Not collected: these areas are NOT assessed'), listOf(d.not_collected.map((x) => `${x.name}: ${x.why}`), '')));
  const bar = h('div', { class: 'rc-filters' }, pick('Risk level', 'level', [['', 'Any level'], ...C.LEVELS.map(([v, , l]) => [v, l])], filters.level, ui), pick('Severity', 'severity', [['', 'Any severity'], ['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']], filters.severity, ui),
    pick('Area', 'category', [['', 'Any area'], ...d.categories.map((c) => [c.id, c.label])], filters.category, ui), pick('Kind', 'kind', [['', 'Any kind'], ...Object.entries(d.kinds).map(([k, v]) => [k, v])], filters.kind, ui),
    pick('Status', 'status', [['', 'Open findings'], ...Object.entries(d.statuses).filter(([k]) => k !== 'open').map(([k, v]) => [k, v.label])], filters.status, ui), d.environments.length ? pick('Environment', 'environment', [['', 'Any environment'], ...d.environments.map((e) => [e, e])], filters.environment, ui) : null,
    h('label', {}, 'Search', h('input', { type: 'search', value: filters.q, 'aria-label': 'Search findings and hosts', onchange: (e) => ui.setF({ q: e.target.value }) })), filters.host ? h('button', { type: 'button', class: 'lnk', onclick: () => ui.setF({ host: '' }) }, 'Show all hosts') : null);
  const hostsT = card(`Hosts (${d.hosts_total})`, d.hosts.length ? table([{ label: 'Score', render: scoreCell }, { label: 'Level', render: (x) => levelBadge(x.level) },
    { label: 'Host', cls: 'wide', render: (x) => h('div', {}, h('a', { href: link('config-risk', { asset: x.asset_id }) }, x.host), muted(`${x.os || 'OS not recorded'}${x.environment ? ' · ' + x.environment : ''}${x.criticality ? ' · criticality ' + x.criticality : ''}`)) },
    { label: 'Coverage', render: (x) => h('span', { title: C.confidenceText(x.confidence) }, `${x.coverage.percent}% `, badge(x.confidence === 'high' ? 'b-ok' : 'b-medium', x.confidence)) }, { label: 'Open', render: (x) => String(x.open) }, { label: 'Could not run', render: (x) => String(x.not_run) },
    { label: '', render: (x) => h('a', { href: safeLink('#/assets?asset=' + encodeURIComponent(x.asset_id)) }, 'Host') }], d.hosts) : empty('No host matches'));
  const list = card(`${filters.status ? d.statuses[filters.status].label : 'Open findings'} (${filters.status && filters.status !== 'open' ? d.not_run_total : d.total})`,
    filters.status && filters.status !== 'open' ? notRunTable(d.not_run, ui) : d.findings.length ? findingsTable(d.findings, ui, false) : empty('No finding matches these filters', 'This does not show that anything is configured securely.'),
    d.total > d.findings.length && !(filters.status && filters.status !== 'open') ? muted(`The first ${d.findings.length} of ${d.total} are listed: narrow the filters.`) : null);
  const notRun = card(`Checks that could not run (${d.not_run_total})`, muted('Stale, unevaluated, unsupported or silent evidence. These add nothing to any score and are not treated as passes.'),
    d.not_run.length ? notRunTable(d.not_run.slice(0, 30), ui) : empty('Every check that applies had current evidence'), d.not_run_total > 30 ? muted(`Showing 30 of ${d.not_run_total}: use the Status filter for the rest.`) : null);
  return h('div', {}, notes, stats, method, top, cats, bar, hostsT, list, notRun, muted(`Generated ${when(d.generated)}. Sources read: ${Object.entries(d.sources).map(([k, v]) => `${k} ${v ? 'ok' : 'FAILED'}`).join(', ')}.`));
}

function findingsTable(rows, ui, compact) {
  return table([{ label: 'Severity', render: (x) => sevBadge(x.severity) }, { label: 'Kind', render: kindBadge },
    { label: 'Finding', cls: 'wide', render: (x) => h('div', {}, h('a', { href: safeLink(ui.href('config-risk', { finding: x.id })) }, x.title), muted(`${x.category_label} · ${x.check_id}`)) },
    { label: 'Host', render: (x) => h('a', { href: safeLink(ui.href('config-risk', { asset: x.asset_id })) }, x.host) }, { label: 'Observed', cls: 'wide', render: (x) => x.observed }, ...(compact ? [] : [{ label: 'Expected', cls: 'wide', render: (x) => x.expected }]),
    { label: 'Points', render: (x) => String(x.points) }, { label: 'Last checked', render: (x) => (x.last_checked ? ftime(x.last_checked) : 'not recorded') }], rows);
}
function notRunTable(rows, ui) {
  return table([{ label: 'Why', render: (x) => badge('b-muted', x.status_label) }, { label: 'Check', cls: 'wide', render: (x) => h('div', {}, h('a', { href: safeLink(ui.href('config-risk', { finding: x.id })) }, x.title), muted(`${x.category_label} · ${x.check_id}`)) },
    { label: 'Host', render: (x) => x.host }, { label: 'Detail', cls: 'wide', render: (x) => x.observed }, { label: 'Last evidence', render: (x) => (x.last_checked ? ftime(x.last_checked) : 'none') }], rows);
}

function hostPage(f, ui) {
  const body = h('div', {}); const out = h('div', { class: 'rc rc-detail' }, h('a', { href: safeLink(ui.href('config-risk', {})) }, '← Server Configuration Risk'), ui.header('Host configuration risk', 'How this host\'s score was calculated, what it rests on, and what could not be checked.'), body);
  section(body, () => api('/config-risk/host?asset=' + encodeURIComponent(String(f.asset).slice(0, 200))), (d) => {
    const x = d.host;
    const head = h('header', { class: 'rc-head' }, h('div', { class: 'rc-badges' }, levelBadge(x.level), badge('b-muted', x.os || 'OS not recorded'), x.environment ? badge('b-muted', x.environment) : null, x.criticality ? badge('b-muted', 'criticality ' + x.criticality) : null),
      h('h2', {}, `${x.host}: ${x.score === null ? 'not scored' : 'score ' + x.score + ' / 100'}`), x.note ? h('div', { class: 'notice rc-warn', role: 'status' }, x.note) : null, listOf(C.explainScore(x, d.method), ''),
      h('div', { class: 'row ow-links' }, h('a', { href: safeLink('#/assets?asset=' + encodeURIComponent(x.asset_id)) }, 'Host overview')));
    const cov = card(`Coverage: ${x.coverage.percent}% (${C.confidenceText(x.confidence)})`, table([{ label: 'Source', key: 'label' }, { label: 'State', render: (s) => { const [tone, label] = C.coverageInfo(s.state); return badge(tone, label); } }, { label: 'Newest evidence', render: (s) => (s.at ? ftime(s.at) : 'none') }, { label: 'Note', cls: 'wide', key: 'detail' }], x.coverage.sources));
    const contrib = card('What the score is made of', x.contributions.length ? table([{ label: 'Points', key: 'points' }, { label: 'Finding', cls: 'wide', render: (c) => h('a', { href: safeLink(ui.href('config-risk', { finding: c.id })) }, c.title) }, { label: 'Calculation', cls: 'wide', render: (c) => C.contributionText(c) }], x.contributions)
      : empty(x.score === null ? 'Not scored' : 'No confirmed finding contributes', x.score === null ? 'No source has current evidence.' : 'This is limited to what was checked: see coverage.'));
    return h('div', {}, head, cov, contrib, card('Open findings', d.findings.length ? findingsTable(d.findings, ui, false) : empty('None in the evidence that was checked')), card('Checks that could not run', d.not_run.length ? notRunTable(d.not_run, ui) : empty('None')));
  }, 'No data.', 'Reading this host\'s evidence…');
  return out;
}

function findingPage(f, ui) {
  const id = f.finding; const body = h('div', {});
  const out = h('div', { class: 'rc rc-detail rm' }, h('a', { href: safeLink(ui.href('config-risk', {})) }, '← Server Configuration Risk'), ui.header('Configuration risk finding', 'Evidence, limits, recommended steps and official documentation. KAVACH changes nothing on any host.'), body);
  const run = section(body, () => api('/config-risk/finding?id=' + id), (d) => findingView(d, () => run()), 'No data.', 'Reading the finding…');
  return out;
}

function findingView(d, reload) {
  const x = d.finding; const a = d.advice;
  const head = h('header', { class: 'rc-head' }, h('div', { class: 'rc-badges' }, sevBadge(x.severity), kindBadge(x), badge('b-muted', x.status_label), badge('b-muted', x.category_label), x.exploit_known ? badge('b-critical', 'public exploit recorded as known') : null),
    h('h2', {}, x.title), h('div', { class: 'notice', role: 'note' }, 'A configuration risk assessment: this does not show that the host can be exploited or has been compromised.'),
    h('dl', { class: 'kv' }, [['Affected host', x.host], ['Operating system', x.os || 'Not recorded'], ['Observed', x.observed], ['Expected or recommended', x.expected], ['Evidence source', x.evidence_source], ['Last checked', x.last_checked ? when(x.last_checked) : 'Not recorded'],
      ['Exploitability context', x.exploitability], ['Confidence', `${x.confidence}: ${x.confidence_text}`], x.contribution ? ['Contribution to the host score', C.contributionText({ points: x.contribution.points, parts: x.contribution.parts })] : ['Contribution to the host score', 'None: this does not count toward a score'],
      x.cves && x.cves.length ? ['CVEs', x.cves.join(', ')] : null, x.fixed_version ? ['Fixed version', x.fixed_version] : null, x.also_reported_by.length ? ['Also reported by', x.also_reported_by.join(', ') + ' (counted once)'] : null].filter(Boolean).flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)])),
    h('div', { class: 'row ow-links' }, d.links.map((l) => h('a', { href: safeLink(l.href) }, l.label))));
  const limits = card('Limits of this finding', listOf(x.limitations.length ? x.limitations : ['No specific limitation is recorded; the general limits of the method still apply.'], ''), h('div', { class: 'rc-unknown' }, h('h4', {}, 'Uncertain or missing: verify before acting'), listOf(d.unknown, 'Nothing further is listed.')));
  const advice = card('Recommended remediation (rule-based, not AI)', h('dl', { class: 'kv' }, [['Why it matters', a.risk], ['Specific fix', a.fix], ['Preconditions and rollback', a.preconditions || 'Not specified for this check.'], ['Service impact', a.impact], ['Verify', a.verify], ['Reversible', a.reversible === true ? 'Yes: the playbook includes a rollback' : 'Not established: confirm before changing']].flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)])), muted(a.note));
  const docs = card('Official documentation', d.docs.length ? h('div', {}, d.docs.map((s) => h('div', { class: 'rm-item' }, outside(s.url, `${s.publisher}: ${s.title}`), muted(`Applies to: ${s.applies_to}`), muted(`Why this page: ${s.reason}`), muted(s.checked), s.anchors.length ? muted('The playbook relies on this wording: ' + s.anchors.map((t) => `"${t}"`).join('; ')) : null)))
    : empty('No official source is registered for this finding', 'Any guidance here is general. Check your vendor documentation for this OS and version.'));
  const facts = card('Evidence given to the AI draft (also the numbered lines it may cite)', table([{ label: 'Ref', cls: 'nw', render: (r) => h('span', { class: 'mono' }, r.ref) }, { label: 'What', cls: 'nw', key: 'label' }, { label: 'Value', cls: 'wide', key: 'value' }], d.facts));
  const io = { ask: (b) => api('/config-risk/finding/ai', { method: 'POST', body: { id: x.id, ...(b || {}) } }), cancel: () => api('/config-risk/finding/ai-cancel', { method: 'POST', body: { id: x.id } }), job: () => api('/config-risk/finding/ai-job?id=' + x.id), feedback: async () => { throw new Error('Feedback is not recorded here.'); } };
  const sources = sourcesCard(d.sources, d, { retrieve: () => api('/config-risk/finding/sources', { method: 'POST', body: { id: x.id } }) }, reload);
  return h('div', {}, head, limits, advice, docs, sources, facts, guidancePanel('/config-risk/finding?id=' + x.id, d, reload, io));
}
