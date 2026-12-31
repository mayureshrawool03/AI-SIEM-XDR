// OWASP Top 10:2025 page: all ten categories and their findings, one page per category (evidence, mappings, blast radius, guidance) and one per finding (owaspfinding.js). Read-only.
import { h, api, table, empty, section, ftime } from './lib.js';
import * as O from './owasp.js';
import { findingView } from './owaspfinding.js';
import { safeLink } from './recommendations.js';

const badge = (tone, text, title) => h('span', { class: 'badge ' + tone, title: title || null }, text);
const sevBadge = (s) => badge('b-' + s, s);
const stateBadge = (s) => badge(O.stateInfo(s).tone, O.stateInfo(s).label, O.stateInfo(s).help);
const relBadge = (r) => badge(r === 'direct' ? 'b-low' : 'rc-hypo', O.relationInfo(r).label, O.relationInfo(r).help);
const prioBadge = (p) => (p && p !== 'none' ? h('span', { class: 'badge b-' + p }, 'priority ' + p) : null);
const muted = (text) => h('div', { class: 'muted small' }, text);
const card = (title, ...kids) => h('div', { class: 'panel' }, h('h3', {}, title), h('div', {}, ...kids));
const link = (href, text, cls) => h('a', { href: safeLink(href), class: cls || null }, text);
const when = (iso) => (iso ? ftime(iso) : 'Not recorded');
const hostLink = (x) => (x.id ? link('#/assets?asset=' + encodeURIComponent(x.id), x.name, 'tag') : h('span', { class: 'tag', title: 'Not a monitored host' }, x.name));
const listOf = (items, none) => (items.length ? h('ul', { class: 'rc-list' }, items.map((x) => h('li', {}, x))) : muted(none));
const EVIDENCE_PAGE = 100;

/** helpers from the console: setF(patch) keeps filters in the address; href(page, params) builds a link; header(title, subtitle, actions) */
export function owaspPage(f, ui) {
  const c = O.filtersOf(f); let fresh = false; const body = h('div', {});
  const refresh = h('button', { type: 'button', title: 'Read the stored data again', onclick: () => { fresh = true; run(); } }, 'Refresh');
  const out = h('div', { class: 'rc ow' + (c.cat || c.finding ? ' rc-detail' : '') }, ui.header('OWASP Top 10:2025', 'Which OWASP Top 10:2025 categories the stored evidence relates to, and what cannot be seen. It is not a compliance result or a security score.', refresh), body);
  const run = section(body, () => {
    const extra = fresh ? '&fresh=1' : ''; fresh = false;
    return api(c.finding ? `/owasp/finding?id=${c.finding}&${O.apiQuery(c)}${extra}` : c.cat ? `/owasp/category?id=${c.cat}&${O.apiQuery(c)}${extra}` : `/owasp?${O.apiQuery(c)}${extra}`);
  }, (d) => (c.finding ? findingPage(d, c, ui) : c.cat ? detailView(d, c, ui) : overview(d, c, ui)), 'No data.', c.finding ? 'Reading this finding and its records…' : 'Reading alerts, incidents, vulnerabilities, configuration checks and telemetry…');
  return out;
}

function editionLine(d) {
  const warn = O.rulesWarning(d.wazuh_rules);
  const line = h('div', { class: 'ow-version' }, h('b', {}, d.version_name), h('a', { class: 'small', href: d.version_url, target: '_blank', rel: 'noopener noreferrer' }, 'Official list (opens owasp.org)'));
  return warn ? h('div', {}, line, h('div', { class: 'notice rc-warn', role: 'note' }, warn)) : line;
}

function findingPage(d, c, ui) {
  const x = d.finding;
  return h('div', {}, editionLine(d), h('a', { href: safeLink(ui.href('owasp', { range: c.range, asset: c.asset })) }, '← All categories'), ' · ',
    h('a', { href: safeLink(ui.href('owasp', { range: c.range, asset: c.asset, cat: x.category.id })) }, `${x.category.code} ${x.category.name}`), findingView(x));
}

function scopeFilters(d, c, ui, extra) {
  const select = (label, key, options, value) => h('label', {}, label, h('select', { 'aria-label': label, onchange: (e) => ui.setF({ [key]: e.target.value }) }, options.map(([v, l]) => h('option', { value: v, selected: (value || '') === v }, l))));
  const hosts = d.hosts.map((x) => [x.id, x.name]); if (c.asset && !hosts.some(([id]) => id === c.asset)) hosts.push([c.asset, c.asset]);
  return h('div', { class: 'rc-filters', role: 'search', 'aria-label': 'Filters' },
    h('div', { class: 'rc-range' }, h('span', { class: 'rc-flabel' }, 'Time range'), h('span', { class: 'seg', role: 'group', 'aria-label': 'Time range' }, O.RANGES.map(([v, l]) => h('button', { type: 'button', 'aria-pressed': c.range === v ? 'true' : 'false', onclick: () => ui.setF({ range: v }) }, l)))),
    select('Host', 'asset', [['', 'All hosts'], ...hosts], c.asset),
    extra(select),
    select('Evidence source', 'source', [['', 'Any source'], ...Object.entries(O.SOURCE_LABEL)], c.source),
    select('Mapping', 'relation', [['', 'Direct or inferred'], ['direct', 'Direct only'], ['inferred', 'Inferred only']], c.relation),
    select('Severity', 'severity', [['', 'Any severity'], ...O.SEVERITIES.map((s) => [s, s])], c.severity),
    h('label', { class: 'rc-check' }, h('input', { type: 'checkbox', checked: c.open === '1', onchange: (e) => ui.setF({ open: e.target.checked ? '1' : '' }) }), 'Open evidence only'),
    O.isFiltered(c) ? h('button', { type: 'button', class: 'lnk', onclick: () => ui.setF({ state: '', priority: '', source: '', relation: '', severity: '', open: '', q: '', category: '' }) }, 'Clear filters') : null);
}

function dataNotes(d) {
  const bad = d.coverage.filter((x) => x.state !== 'ok');
  return [d.notes.map((n) => h('div', { class: 'notice' }, n)),
    bad.length ? h('div', { class: 'notice rc-warn', role: 'status' }, `Not all data could be read: ${bad.map((x) => `${x.label} (${x.detail})`).join('; ')}`) : null];
}

// ------------------------------------------------------------------ overview
function overview(d, c, ui) {
  const shown = O.filterCategories(d.categories, c); const none = O.overviewEmpty(shown.length, c);
  const keep = { range: c.range, asset: c.asset, source: c.source, relation: c.relation, severity: c.severity, open: c.open };
  const tiles = h('div', { class: 'rc-tiles', role: 'group', 'aria-label': 'Categories by state' }, Object.entries(O.STATE).map(([k, v]) => h('button', { type: 'button', class: 'rc-tile ow-tile-' + k, title: v.help, 'aria-pressed': c.state === k ? 'true' : 'false', onclick: () => ui.setF({ state: c.state === k ? '' : k }) }, h('span', { class: 'rc-tile-n' }, String(d.totals[k])), h('span', {}, v.label))));
  const item = (x) => h('li', { class: 'rc-card' + (x.priority !== 'none' ? ' rc-sev-' + x.priority : '') },
    h('div', { class: 'rc-badges' }, stateBadge(x.state), prioBadge(x.priority), x.state === 'evidence' ? relBadge(x.relation) : null, x.confidence ? h('span', { class: 'tag' }, 'mapping confidence up to ' + x.confidence) : null),
    h('h4', {}, link(ui.href('owasp', { ...keep, cat: x.id }), `${x.code} ${x.name}`)),
    h('p', {}, x.why),
    h('a', { class: 'small', href: x.url, target: '_blank', rel: 'noopener noreferrer' }, 'OWASP description (opens owasp.org)'),
    x.state === 'evidence' ? h('dl', { class: 'rc-meta' }, h('dt', {}, 'Evidence'), h('dd', {}, `${x.items} (${x.open} open)`), h('dt', {}, 'Affected'), h('dd', {}, O.plural(x.hosts.length, 'host or resource', 'hosts or resources')),
      h('dt', {}, 'Sources'), h('dd', {}, Object.entries(x.by_source).map(([s, n]) => `${O.SOURCE_LABEL[s]} ${n}`).join(', ')), h('dt', {}, 'Latest'), h('dd', {}, when(x.last_ts))) : null,
    O.isEvidenceFiltered(c) && x.items ? muted(`${O.matchingCount(x, c)} item(s) match the evidence filters.`) : null,
    x.hosts.length ? h('div', { class: 'rc-hosts' }, x.hosts.slice(0, 5).map(hostLink), x.hosts.length > 5 ? muted(`+${x.hosts.length - 5} more`) : null) : null,
    x.monitored.length ? muted('Telemetry received: ' + x.monitored.map((t) => t.label + (t.hosts ? ` (${O.plural(t.hosts, 'host')})` : '') + (t.stale ? ` STALE, newest ${when(t.last_ts)}` : '')).join('; ')) : null,
    x.blind.length ? muted('NOT received: ' + x.blind.map((t) => t.label).join('; ')) : null);
  const assets = d.assets.length ? table([
    { label: 'Host or resource', cls: 'wide', render: hostLink },
    { label: 'Worst open', render: (a) => (a.severity ? sevBadge(a.severity) : 'None open') },
    { label: 'Categories with evidence', cls: 'wide', render: (a) => h('span', {}, a.categories.map((id) => link(ui.href('owasp', { ...keep, asset: a.id || c.asset, cat: id }), id, 'tag'))) },
    { label: 'Evidence items', render: (a) => `${a.items} (${a.open} open)` }], d.assets) : empty('No asset has matching evidence', 'This does not show that any asset is secure. See each category for what is and is not monitored.');
  const unmapped = d.unmapped.length ? table([
    { label: 'Severity', render: (u) => sevBadge(u.severity) }, { label: 'Source', render: (u) => O.SOURCE_LABEL[u.source] },
    { label: 'Detection', cls: 'wide', render: (u) => h('div', {}, link((u.links[u.links.length - 1] || {}).href, u.title), h('div', { class: 'muted small mono' }, u.underlying)) },
    { label: 'Records', render: (u) => `${u.items} on ${O.plural(u.hosts, 'host')}` }, { label: 'Why it has no category', cls: 'wide', render: (u) => u.reason }], d.unmapped) : muted('Nothing unmapped was found in the sources that were read.');
  // all findings in one table; the filters above hide rows here, they never change a category's result
  const findingBox = h('div', {}); let limit = 50;
  const drawFindings = (cur) => {
    const list = O.filterEvidence(d.findings, cur);
    findingBox.replaceChildren(...[h('div', { class: 'muted small', role: 'status', 'aria-live': 'polite' }, `Showing ${Math.min(limit, list.length)} of ${list.length} matching, ${d.findings_total} in all.${d.findings_total > d.findings.length ? ` Only the first ${d.findings.length}, open and most severe first, are listed here; open a category or choose one host to see more.` : ''}`),
      list.length ? table([
        { label: 'Severity', render: (i) => sevBadge(i.severity) },
        { label: 'Category', render: (i) => link(ui.href('owasp', { ...keep, cat: i.category }), `${i.code} ${i.category_name}`) },
        { label: 'Finding', cls: 'wide', render: (i) => h('div', {}, link(ui.href('owasp', { range: c.range, asset: c.asset, finding: i.finding_id }), i.title), muted(i.evidence)) },
        { label: 'Host or asset', render: (i) => (i.hosts.length ? h('div', {}, i.hosts.slice(0, 3).map(hostLink), i.hosts.length > 3 ? muted(`+${i.hosts.length - 3} more`) : null) : muted('Not recorded')) },
        { label: 'Mapping', render: (i) => h('div', {}, relBadge(i.relation), muted('confidence ' + i.confidence)) },
        { label: 'Status', render: (i) => h('div', {}, badge(i.open ? 'b-medium' : 'b-muted', O.triageLabel(i.triage)), i.stale ? badge('b-high', 'stale', 'The newest data behind this finding is old') : null) },
        { label: 'Latest observed', render: (i) => when(i.last_ts) },
        { label: 'Source records', render: (i) => h('div', {}, i.links.slice(0, 3).map((l) => h('div', {}, link(l.href, l.label)))) }], list.slice(0, limit))
        : d.findings_total ? empty('No finding matches these filters', 'Clear the filters to see all findings.') : empty('No finding in this range', 'No stored evidence maps to a category. This does not show that anything is secure: see which categories are not monitored, stale or unavailable.'),
      list.length > limit ? h('button', { type: 'button', onclick: () => { limit += 100; drawFindings(cur); } }, 'Show more') : null].filter(Boolean));
  };
  const search = h('input', { type: 'search', 'aria-label': 'Search findings', placeholder: 'Title, rule, host, finding ID…', value: c.q, oninput: (e) => { limit = 50; drawFindings({ ...c, q: e.target.value }); } });
  drawFindings(c);
  return h('div', {}, editionLine(d), ...dataNotes(d).flat(),
    h('div', { class: 'notice', role: 'note' }, O.coverageSentence(d.totals)),
    tiles,
    scopeFilters(d, c, ui, (select) => [select('Category', 'category', [['', 'Any category'], ...[...d.categories].sort((a, b) => a.id.localeCompare(b.id)).map((x) => [x.id, `${x.code} ${x.name}`])], c.category), select('Result', 'state', [['', 'Any result'], ...Object.entries(O.STATE).map(([k, v]) => [k, v.label])], c.state), select('Priority', 'priority', [['', 'Any priority'], ...O.PRIORITIES], c.priority)]),
    muted(d.priority_rule),
    h('div', { class: 'muted small', role: 'status', 'aria-live': 'polite' }, `Showing ${shown.length} of 10 categories. Read ${when(d.generated)}. Current-state sources (vulnerabilities, ports, agent health) show the latest stored state whatever the time range.`),
    none ? h('div', { class: 'panel' }, empty(none.title, none.hint)) : h('ol', { class: 'rc-cards ow-cards' }, shown.map(item)),
    card(`Findings (${d.findings_total})`, h('label', { class: 'ow-search' }, 'Search ', search), findingBox),
    card('Affected assets', assets),
    card(`Unmapped evidence (${d.unmapped_total})`, muted('Detections in this range that no mapping places in an OWASP category. They are not counted above.'), unmapped, d.unmapped_total > d.unmapped.length ? muted(`The ${d.unmapped.length} highest are listed.`) : null),
    h('details', { class: 'rc-coverage' }, h('summary', {}, 'Data and telemetry checked'), h('div', {},
      d.telemetry.map((t) => h('div', { class: 'rc-cov rc-cov-' + (t.state === 'unavailable' ? 'unavailable' : t.state === 'receiving' ? 'ok' : 'empty') }, h('span', { class: 'rc-cov-state' }, t.state === 'receiving' ? 'Received' : t.state === 'none' ? 'Not received' : 'Not known'), h('b', {}, t.label),
        h('span', { class: 'muted' }, t.state === 'receiving' ? (t.hosts ? O.plural(t.hosts, 'host') : '') : t.state === 'none' ? (t.reason || t.enable) : t.reason || ''))),
      d.coverage.map((x) => h('div', { class: 'rc-cov rc-cov-' + (x.state === 'ok' ? 'ok' : 'unavailable') }, h('span', { class: 'rc-cov-state' }, x.state === 'ok' ? 'Read' : x.state === 'partial' ? 'Partly read' : 'Not read'), h('b', {}, x.label), h('span', { class: 'muted' }, x.detail))))));
}

// ------------------------------------------------------------------ one category
function detailView(d, c, ui) {
  const x = d.category;
  const back = link(ui.href('owasp', { range: c.range, asset: c.asset }), '← All categories');
  const head = h('header', { class: 'rc-head' }, h('div', { class: 'rc-badges' }, stateBadge(x.state), prioBadge(x.priority), x.state === 'evidence' ? relBadge(x.relation) : null), h('h2', {}, `${x.code} ${x.name}`), h('a', { class: 'small', href: x.url, target: '_blank', rel: 'noopener noreferrer' }, 'OWASP description (opens owasp.org)'), h('p', {}, x.why), x.state === 'evidence' ? muted(x.basis) : null);

  const watch = card('What is and is not monitored', h('div', { class: 'rc-two' },
    h('section', { class: 'rc-side rc-known' }, h('h4', {}, 'Telemetry received'), listOf(x.monitored.map((t) => t.label + (t.hosts ? `: ${O.plural(t.hosts, 'host')}` : '')), 'None of the telemetry this category uses was received.')),
    h('section', { class: 'rc-side rc-potential' }, h('h4', {}, 'Not received or not readable'), listOf([...x.blind.map((t) => `${t.label}: not received. ${t.enable}`), ...x.unavailable.map((t) => `${t.label}: ${t.reason}.`)], 'All telemetry this product uses for the category was received. That is still only part of the category.'))),
    h('div', { class: 'rc-unknown' }, h('h4', {}, 'What this product cannot see for this category'), h('p', {}, d.not_visible)));

  // evidence, filtered here: filters hide items, they never change the result above
  const listBox = h('div', {}); let limit = EVIDENCE_PAGE;
  const evidenceCard = (i) => h('li', { class: 'rc-card rc-sev-' + i.severity },
    h('div', { class: 'rc-badges' }, sevBadge(i.severity), relBadge(i.relation), h('span', { class: 'tag' }, 'confidence ' + i.confidence), h('span', { class: 'tag' }, O.SOURCE_LABEL[i.source]), badge(i.open ? 'b-medium' : 'b-muted', i.status.replace('_', ' '))),
    h('h4', {}, link(ui.href('owasp', { range: c.range, asset: c.asset, finding: i.finding_id }), i.title)), h('p', {}, i.evidence), i.stale ? h('div', { class: 'notice rc-warn' }, 'Stale: the newest data behind this finding is old.') : null,
    h('dl', { class: 'rc-meta' }, h('dt', {}, i.source === 'vulnerabilities' ? 'Package' : 'Rule or check'), h('dd', { class: 'mono' }, i.underlying), h('dt', {}, 'Mapping'), h('dd', { class: 'mono' }, i.mapping_id),
      h('dt', {}, 'First'), h('dd', {}, when(i.first_ts)), h('dt', {}, 'Latest'), h('dd', {}, when(i.last_ts)), h('dt', {}, 'Status'), h('dd', {}, i.status_text)),
    muted('Why it is mapped here: ' + i.rationale),
    h('div', { class: 'rc-hosts' }, i.hosts.length ? i.hosts.slice(0, 8).map(hostLink) : muted('No host is named.'), i.hosts.length > 8 ? muted(`+${i.hosts.length - 8} more`) : null),
    h('div', { class: 'row ow-links' }, link(ui.href('owasp', { range: c.range, asset: c.asset, finding: i.finding_id }), 'Full alert details'), i.links.map((l) => link(l.href, l.label))));
  const draw = (cur) => {
    const shown = O.filterEvidence(d.evidence, { ...cur, category: '' }); const none = O.evidenceEmpty(x, shown.length, d.evidence.length, cur);
    listBox.replaceChildren(...[h('div', { class: 'muted small', role: 'status', 'aria-live': 'polite' }, `Showing ${Math.min(limit, shown.length)} of ${shown.length} matching, ${d.evidence_total} in all.${d.evidence_total > d.evidence.length ? ` Only the first ${d.evidence.length}, open and most severe first, are listed; choose one host or a shorter range to see the rest.` : ''}`),
      none ? empty(none.title, none.hint) : h('ol', { class: 'rc-cards' }, shown.slice(0, limit).map(evidenceCard)),
      shown.length > limit ? h('button', { type: 'button', onclick: () => { limit += EVIDENCE_PAGE; draw(cur); } }, 'Show more') : null].filter(Boolean));
  };
  const search = h('input', { type: 'search', 'aria-label': 'Search this evidence', placeholder: 'Title, rule, host…', value: c.q, oninput: (e) => { limit = EVIDENCE_PAGE; draw({ ...c, q: e.target.value }); } });
  draw(c);

  const b = d.blast; const rows = (list, href) => list.map((e) => h('li', {}, href ? link(href(e), e.name) : h('span', {}, e.name), (e.why || []).map(muted)));
  const group = (title, list, none) => h('div', { class: 'rc-group' }, h('h5', {}, `${title} (${list.length})`), list.length ? h('ul', { class: 'rc-entities' }, list) : muted(none));
  const blast = card('Blast radius of the open evidence', d.blast_error ? h('div', { class: 'notice rc-warn' }, d.blast_error) : !b ? muted('Not available: no open evidence names a host, account or address.') : [h('div', { class: 'rc-two' },
    h('section', { class: 'rc-side rc-known' }, h('h4', {}, 'Known: named in the evidence'), group('Hosts', rows(b.known.hosts, (e) => '#/assets?asset=' + encodeURIComponent(e.id)), 'No monitored host is named.'), group('Accounts', rows(b.known.users), 'No account is named.'), group('Source addresses', rows(b.known.sources), 'No source address is recorded.'), group('Other resources', rows(b.known.assets), 'None.')),
    h('section', { class: 'rc-side rc-potential' }, h('h4', {}, 'Possible (estimate)'), group('Connected hosts', rows(b.potential.hosts, (e) => '#/assets?asset=' + encodeURIComponent(e.id)), 'No further connected host was found in the data checked. That does not prove there is none.'), group('Services on known hosts', rows(b.potential.services), 'None known.'))),
    h('div', { class: 'rc-unknown' }, h('h4', {}, 'What is unknown'), listOf(b.unknown, 'Nothing further is listed.'))]);

  const guidance = card('Suggested next steps', h('div', { class: 'rc-two' }, h('section', {}, h('h4', {}, 'Investigate'), listOf(d.investigate, '')), h('section', {}, h('h4', {}, 'Remediate (advisory)'), listOf(d.remediate, ''))), muted('Fixed guidance for the category. Nothing is changed on any system.'));
  const mappings = card('Mappings that can place evidence here', d.mappings.length ? table([
    { label: 'Mapping', cls: 'wide', render: (m) => h('div', {}, h('span', { class: 'mono' }, m.id), muted(m.rationale)) }, { label: 'Matches', cls: 'wide', render: (m) => `${O.SOURCE_LABEL[m.source]}: ${m.match}` },
    { label: 'Type', render: (m) => relBadge(m.relation) }, { label: 'Confidence', render: (m) => m.confidence },
    { label: 'Needs', cls: 'wide', render: (m) => m.telemetry.map((t) => `${t.label} (${t.state === 'receiving' ? 'received' : t.state === 'none' ? 'not received' : 'not known'})`).join('; ') }, { label: 'Items here', render: (m) => String(m.matched) }], d.mappings)
    : muted('None. Nothing in this product detects this category.'), muted('Incidents are added to a category when one of their member alerts is mapped to it, always as inferred.'));

  return h('div', {}, editionLine(d), back, head, ...dataNotes(d).flat(), watch,
    card('Evidence', scopeFilters(d, c, ui, () => h('label', {}, 'Search', search)), listBox), blast, guidance, mappings);
}
