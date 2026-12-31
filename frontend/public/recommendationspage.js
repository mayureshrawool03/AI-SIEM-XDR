// Recommendations page: a prioritized list with filters, and one page per recommendation with its evidence, blast radius, remediation, status, optional AI hypotheses and history.
// Nothing here changes any system. A status change and a response request are each reviewed in a dialog, confirmed, and written to the audit history by the API.
import { h, api, table, loading, empty, errBox, modal, toast, section, ftime } from './lib.js';
import * as R from './recommendations.js';
import { findingView } from './remediationpage.js';

const sevBadge = (s) => h('span', { class: 'badge b-' + s }, s);
const statusBadge = (s) => h('span', { class: 'badge ' + (R.STATUS_TONE[s] || 'b-muted') }, R.STATUS_LABEL[s] || s);
const kindBadge = (k) => h('span', { class: 'badge ' + (k === 'unconfirmed' ? 'rc-hypo' : 'rc-fact'), title: R.KIND_HELP[k] || '' }, R.kindLabel(k));
const when = (iso) => (iso ? ftime(iso) : 'Not recorded');
const link = (href, text, cls) => h('a', { href: R.safeLink(href), class: cls || null }, text);
const card = (title, ...kids) => h('div', { class: 'panel' }, h('h3', {}, title), h('div', {}, ...kids));
const muted = (text) => h('div', { class: 'muted small' }, text);
const listOf = (items, none) => (items.length ? h('ul', { class: 'rc-list' }, items.map((x) => h('li', {}, x))) : muted(none));

/** helpers from the console: setF(patch) keeps filters in the address; href(page, params) builds a link; header(title, subtitle, actions) */
export function recommendationsPage(f, ui) {
  const c = R.filtersOf(f);
  return f.id ? detailPage(f, c, ui) : listPage(f, c, ui);
}
const keep = (c) => Object.fromEntries(Object.entries({ range: c.range, severity: c.severity, category: c.category, blast: c.blast, asset: c.asset, cve: c.cve, exposure: c.exposure, pot: c.pot, status: c.status, sort: c.sort === 'priority' ? '' : c.sort }).filter(([, v]) => v));

// ------------------------------------------------------------------ list
let wantFresh = false;
function listPage(f, c, ui) {
  const body = h('div', {});
  const refresh = h('button', { type: 'button', title: 'Read the stored data again', onclick: () => { wantFresh = true; run(); } }, 'Refresh');
  const out = h('div', { class: 'rc' }, ui.header('Recommendations', 'What to look at first, why it matters and what to do. Built by fixed rules from the data the platform has collected. AI hypotheses are optional and always marked.', refresh), body);
  const run = section(body, () => { const fresh = wantFresh; wantFresh = false; return api(`/recommendations?range=${encodeURIComponent(c.range)}${fresh ? '&fresh=1' : ''}`); }, (d) => listView(d, c, ui), 'No data.', 'Reading alerts, incidents, vulnerabilities, hosts and response actions…');
  return out;
}
function listView(d, c, ui) {
  const items = R.apply(d.items, c); const counts = R.openBySeverity(d.items);
  const select = (label, key, options, value, onchange) => h('label', {}, label, h('select', { 'aria-label': label, onchange: onchange || ((e) => ui.setF({ [key]: e.target.value, id: '' })) }, options.map(([v, l]) => h('option', { value: v, selected: (value || '') === v }, l))));
  const categories = [['', 'All categories'], ...Object.entries(d.categories).filter(([k]) => d.items.some((i) => i.category === k) || k === c.category)];
  const assets = R.assetOptions(d.items, c.pot === '1'); if (c.asset && !assets.some(([id]) => id === c.asset)) assets.push([c.asset, c.asset]);
  const filters = h('div', { class: 'rc-filters', role: 'search', 'aria-label': 'Filter recommendations' },
    h('div', { class: 'rc-range' }, h('span', { class: 'rc-flabel' }, 'Time range'), h('span', { class: 'seg', role: 'group', 'aria-label': 'Time range' }, R.RANGES.map(([v, l]) => h('button', { type: 'button', 'aria-pressed': c.range === v ? 'true' : 'false', onclick: () => ui.setF({ range: v }) }, l)))),
    select('Severity', 'severity', [['', 'Any severity'], ...R.SEVERITIES.map((s) => [s, s])], c.severity), select('Category', 'category', categories, c.category), select('Blast radius', 'blast', R.BLAST, c.blast),
    select('Affected asset', 'asset', [['', 'Any asset'], ...assets], c.asset), select('Status', 'status', R.STATUS_FILTERS, c.status), select('Exposure', 'exposure', R.EXPOSURE, c.exposure),
    h('label', {}, 'Vulnerability (CVE)', h('input', { type: 'search', 'aria-label': 'Vulnerability id', placeholder: 'CVE-…', value: c.cve, maxlength: 40, onchange: (e) => ui.setF({ cve: e.target.value.trim(), id: '' }) })),
    select('Sort by', 'sort', R.SORTS, c.sort),
    h('label', { class: 'rc-check' }, h('input', { type: 'checkbox', checked: c.pot === '1', onchange: (e) => ui.setF({ pot: e.target.checked ? '1' : '' }) }), 'Asset filter includes possibly affected'),
    R.isFiltered(c) ? h('button', { type: 'button', class: 'lnk', onclick: () => ui.setF({ severity: '', category: '', blast: '', asset: '', cve: '', exposure: '', pot: '', status: '' }) }, 'Clear filters') : null);
  const tiles = h('div', { class: 'rc-tiles', role: 'group', 'aria-label': 'Open recommendations by severity' }, R.SEVERITIES.map((s) => h('button', { type: 'button', class: 'rc-tile rc-t-' + s, 'aria-pressed': c.severity === s ? 'true' : 'false', onclick: () => ui.setF({ severity: c.severity === s ? '' : s }) }, h('span', { class: 'rc-tile-n' }, String(counts[s])), h('span', {}, `Open ${s}`))));
  const cov = R.coverageSummary(d.coverage);
  const coverage = h('details', { class: 'rc-coverage' + (cov.unavailable ? ' rc-bad' : ''), open: cov.unavailable ? true : null }, h('summary', {}, cov.text),
    h('div', {}, d.coverage.map((x) => h('div', { class: 'rc-cov rc-cov-' + x.state }, h('span', { class: 'rc-cov-state' }, x.state === 'ok' ? 'Used' : x.state === 'empty' ? 'Nothing to use' : 'Not read'), h('b', {}, x.label), x.detail ? h('span', { class: 'muted' }, x.detail) : null))));
  const none = R.emptyState(d.items.length, items.length, d.coverage, c);
  const goneShown = d.gone.filter((g) => (c.status === 'all' || c.status === g.status || (c.status === '' && (g.status === 'in_progress' || g.status === 'new'))) && (!c.severity || g.severity === c.severity) && (!c.category || g.category === c.category) && !c.asset && !c.blast);
  return h('div', {},
    d.status_store.available ? null : h('div', { class: 'notice', role: 'status' }, `Statuses cannot be saved or shown: ${d.status_store.reason}. Every item appears as new.`),
    tiles, filters, coverage, d.notes.map((n) => h('div', { class: 'muted small rc-note' }, n)),
    h('div', { class: 'muted small', role: 'status', 'aria-live': 'polite' }, `Showing ${items.length} of ${R.plural(d.items.length, 'recommendation')}. Read ${when(d.generated)}.`),
    c.sort === 'priority' ? h('div', { class: 'muted small' }, R.PRIORITY_RULE) : null,
    none ? h('div', { class: 'panel' }, empty(none.title, none.hint), none.clear ? h('div', { class: 'row rc-center' }, h('button', { type: 'button', onclick: () => ui.setF({ severity: '', category: '', blast: '', asset: '', cve: '', exposure: '', pot: '', status: '' }) }, 'Clear filters')) : null)
      : h('ol', { class: 'rc-cards' }, items.map((i) => itemCard(i, c, ui))),
    goneShown.length ? card('Saved status, not in this list', muted('These have a saved status but are not listed. The issue may have been fixed, the evidence may be older than the time range, or it may rank below the items listed for its category. Being absent does not prove a fix.'),
      table([{ label: 'Recommendation', cls: 'wide', render: (g) => link(ui.href('recommendations', { ...keep(c), id: g.id }), g.title) }, { label: 'Severity', render: (g) => (g.severity ? sevBadge(g.severity) : '—') }, { label: 'Status', render: (g) => statusBadge(g.status) }, { label: 'Set by', render: (g) => `${g.status_by} · ${when(g.status_ts)}` }], goneShown)) : null);
}
function itemCard(i, c, ui) {
  const b = R.blastText(i.counts);
  return h('li', { class: 'rc-card rc-sev-' + i.severity },
    h('div', { class: 'rc-badges' }, sevBadge(i.severity), kindBadge(i.kind), h('span', { class: 'tag' }, i.category_label), statusBadge(i.status), i.new_evidence.length ? h('span', { class: 'badge b-high', title: i.new_evidence.join('; ') }, 'new evidence') : null, i.has_ai ? h('span', { class: 'badge rc-hypo' }, 'AI notes') : null),
    h('h4', {}, link(ui.href('recommendations', { ...keep(c), id: i.id }), i.title)),
    h('p', {}, i.issue),
    h('dl', { class: 'rc-meta' },
      h('dt', {}, 'Known blast radius'), h('dd', {}, b.known), h('dt', {}, 'Possible (estimate)'), h('dd', { class: i.counts.potential_hosts ? '' : 'muted' }, b.potential),
      i.category === 'vulnerability' ? [h('dt', {}, 'Exposure'), h('dd', { class: i.exposure === 'listening' ? '' : 'muted' }, (R.EXPOSURE.find((x) => x[0] === i.exposure) || [])[1] || 'Exposure unknown')] : null,
      h('dt', {}, 'Confidence'), h('dd', {}, i.confidence), h('dt', {}, i.time_basis === 'current' ? 'Basis' : 'Latest evidence'), h('dd', {}, i.time_basis === 'current' ? 'Current state' : when(i.last_ts))),
    i.hosts.length ? h('div', { class: 'rc-hosts' }, i.hosts.slice(0, 4).map((x) => h('button', { type: 'button', class: 'tag rc-hostbtn', title: 'Show recommendations that name this host', onclick: () => ui.setF({ asset: x.id }) }, x.name)), i.hosts.length > 4 ? muted(`+${i.hosts.length - 4} more`) : null) : null);
}

// ------------------------------------------------------------------ one recommendation
function detailPage(f, c, ui) {
  const body = h('div', {}); const id = String(f.id).slice(0, 40);
  const back = link(ui.href('recommendations', keep(c)), '← All recommendations');
  const out = h('div', { class: 'rc rc-detail' }, back, body);
  const load = async () => {
    if (!body.firstChild) body.replaceChildren(loading('Reading the evidence and working out the blast radius…'));
    let d;
    try { d = await api(`/recommendations/item?id=${encodeURIComponent(id)}&range=${c.range}`); }
    catch (e) {
      if (e.status === 401) return;
      if (e.status === 404) { body.replaceChildren(h('div', { class: 'panel' }, empty('This recommendation is not in the current data', e.message), h('div', { class: 'row rc-center' }, h('button', { type: 'button', onclick: () => ui.setF({ range: '30d' }) }, 'Look at the last 30 days'), link(ui.href('recommendations', keep(c)), 'Back to the list', 'btn')))); return; }
      body.replaceChildren(errBox(e, () => { body.replaceChildren(); load(); })); return;
    }
    body.replaceChildren(detailView(d, c, ui, load));
  };
  load();
  return out;
}

function detailView(d, c, ui, reload) {
  const store = d.status_store;
  const head = h('header', { class: 'rc-head' }, h('div', { class: 'rc-badges' }, sevBadge(d.severity), kindBadge(d.kind), h('span', { class: 'tag' }, d.category_label), statusBadge(d.status)),
    h('h2', {}, d.title),
    d.status_by ? muted(`${R.STATUS_LABEL[d.status]} set by ${d.status_by}, ${when(d.status_ts)}${d.status_note ? ': ' + d.status_note : ''}`) : null,
    d.new_evidence.length ? h('div', { class: 'notice rc-warn', role: 'status' }, `New evidence since it was marked ${R.STATUS_LABEL[d.status].toLowerCase()}: ${d.new_evidence.join('; ')}.`) : null,
    h('div', { class: 'row rc-actions', role: 'group', 'aria-label': 'Change status' }, d.can.triage && store.available ? R.transitions(d.status).map(([to, label], n) => h('button', { type: 'button', class: n === 0 ? 'primary' : null, onclick: () => statusDialog(d, to, label, reload) }, label))
      : muted(!d.can.triage ? 'Your role can view recommendations but not change their status.' : 'Status cannot be changed: ' + store.reason)));

  const why = card('The issue and why it matters', h('p', {}, d.issue), h('p', {}, d.why), h('div', { class: 'rc-two' },
    h('div', {}, h('h4', {}, 'What the records show'), listOf(d.impact.confirmed, 'Nothing is recorded.')), h('div', {}, h('h4', {}, 'What they do not show'), listOf(d.notConfirmed, 'No limit is listed.'))));
  const basis = card('Severity and confidence', h('dl', { class: 'kv' }, [['Severity', h('span', {}, sevBadge(d.severity), muted(d.severity_basis))], ['Confidence', h('span', {}, h('b', {}, d.confidence), muted(d.confidence_basis))], ['Time range', d.time_range],
    ['First evidence', d.time_basis === 'current' && !d.first_ts ? 'Not tracked' : when(d.first_ts)], ['Latest evidence', when(d.last_ts)], ['Records behind this', String(d.evidence_total)], ['Read', when(d.generated)]].flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)])));
  const ev = card('Evidence and links', h('ul', { class: 'rc-evidence' }, d.evidence.map((e) => h('li', {}, h('span', { class: 'tag' }, e.type), h('div', {}, link(e.href, e.label), e.detail || e.ts ? muted([e.detail, e.ts ? when(e.ts) : ''].filter(Boolean).join(' · ')) : null)))),
    d.evidence_total > d.evidence.length ? muted(`${d.evidence.length} links are shown; ${d.evidence_total} records are behind this recommendation. Follow the links to see all of them.`) : null);

  return h('div', {}, head, why, h('div', { class: 'rc-grid' }, basis, ev), d.findings ? findingsPanel(d, ui) : null, blastPanel(d, c), remediation(d), responsePanel(d, reload), aiPanel(d, c, reload), historyPanel(d),
    d.coverage.length ? card('Data that was missing or could not be read', d.coverage.map((x) => h('div', { class: 'rc-cov rc-cov-' + x.state }, h('span', { class: 'rc-cov-state' }, x.state === 'empty' ? 'Nothing to use' : 'Not read'), h('b', {}, x.label), h('span', { class: 'muted' }, x.detail)))) : null);
}

function blastPanel(d, c) {
  const b = d.blast; const n = b.counts;
  const hostRow = (x) => h('li', {}, h('div', {}, link('#/assets?asset=' + encodeURIComponent(x.id), x.name), x.criticality ? h('span', { class: 'tag' }, 'criticality: ' + x.criticality) : null, x.environment ? h('span', { class: 'tag' }, x.environment) : null), x.why.map((w) => muted(w)));
  const group = (title, rows, none) => h('div', { class: 'rc-group' }, h('h5', {}, `${title} (${rows.length})`), rows.length ? h('ul', { class: 'rc-entities' }, rows) : muted(none));
  const plain = (x, href) => h('li', {}, href ? link(href, x.name) : h('span', {}, x.name), x.why.map((w) => muted(w)));
  const stat = (value, label, est) => h('div', { class: 'rc-stat' + (est ? ' rc-est' : '') }, h('span', { class: 'rc-stat-n' }, value), h('span', {}, label));
  return card('Blast radius',
    b.scope === 'unknown' ? h('div', { class: 'notice rc-warn', role: 'status' }, 'Scope unknown: no host could be identified from the evidence. This is not the same as no host being affected.') : muted('The full scope is not known: see "What is unknown" below.'),
    h('div', { class: 'rc-stats' }, stat(n.known_hosts ? String(n.known_hosts) : 'Unknown', 'known affected hosts'), stat(String(n.known_users), 'accounts in the evidence'), stat(String(n.known_services + n.known_assets), 'services, processes and other assets named'), stat(String(n.potential_hosts), 'more hosts possibly connected (estimate)', true), stat(String(n.potential_services), 'more services on known hosts (estimate)', true)),
    h('div', { class: 'rc-two' },
      h('section', { class: 'rc-side rc-known', 'aria-label': 'Known: named in the evidence' }, h('h4', {}, 'Known: named in the evidence'),
        group('Hosts', b.known.hosts.map(hostRow), 'No host is named.'),
        group('Accounts', b.known.users.map((u) => plain(u, '#/security-events?user=' + encodeURIComponent(u.id) + '&range=' + c.range)), 'No account is named.'),
        group('Source addresses', b.known.sources.map((s) => plain(s, '#/security-events?src=' + encodeURIComponent(s.id) + '&range=' + c.range)), 'No source address is recorded.'),
        group('Services, processes and packages', b.known.services.map((s) => plain(s)), 'None is named.'),
        group('Other assets', b.known.assets.map((s) => plain(s)), 'None is named.')),
      h('section', { class: 'rc-side rc-potential', 'aria-label': 'Possible: estimate' }, h('h4', {}, 'Possible: connected in stored data ', h('span', { class: 'badge rc-hypo' }, 'estimate')),
        muted('A shared account, address or connection shows a path. It does not show that anything spread along it.'),
        group('Hosts', b.potential.hosts.map(hostRow), 'No further host was linked by the data that could be checked. That does not prove there is none.'),
        group('Services on known hosts', b.potential.services.map((s) => plain(s)), 'No other exposed service is known on these hosts.'))),
    h('h4', {}, 'Relationships seen in the data'),
    b.relationships.length ? table([{ label: 'From', render: (r) => r.from }, { label: 'To', render: (r) => r.to }, { label: 'Relationship', render: (r) => r.type }, { label: 'Evidence', cls: 'wide', render: (r) => r.detail }], b.relationships) : muted('No relationship between entities was found in the stored data. Application dependencies are not collected.'),
    h('h4', {}, 'Impact'),
    h('div', { class: 'rc-two' },
      h('section', { class: 'rc-side rc-known' }, h('h4', {}, 'Confirmed impact'), listOf(d.impact.confirmed, 'No impact is confirmed.'), muted(d.impact.confirmed_note)),
      h('section', { class: 'rc-side rc-potential' }, h('h4', {}, 'If it spreads or stays unresolved ', h('span', { class: 'badge rc-hypo' }, 'estimate')), d.impact.potential.length ? d.impact.potential.map((p) => h('div', {}, h('p', {}, p.text), muted('Basis: ' + p.basis))) : muted('No estimate is given.'))),
    h('div', { class: 'rc-unknown' }, h('h4', {}, 'What is unknown'), listOf(b.unknown, 'Nothing further is listed.')));
}

const remediation = (d) => card('Remediation steps', h('ol', { class: 'rc-steps' }, d.remediation.map((s) => h('li', {}, h('div', {}, s.text), s.detail ? muted(s.detail) : null))), muted('Fixed guidance for this kind of issue. Check it against your own procedures before acting.'));

// ------------------------------------------------------------------ status change: review, then confirm
function statusDialog(d, to, label, reload) {
  modal(`${label}: review the change`, (b, close) => {
    const note = h('textarea', { rows: 3, maxlength: 1000, 'aria-label': 'Note', placeholder: ['resolved', 'dismissed'].includes(to) ? 'What was done, or why it is dismissed (required)' : 'Note (optional)' });
    const ok = h('input', { type: 'checkbox' }); const why = h('div', { class: 'muted small', 'aria-live': 'polite' }); const err = h('div', { role: 'alert' });
    const go = h('button', { type: 'button', class: 'primary' }, `Confirm: ${label}`);
    const check = () => { const p = R.statusProblem(to, note.value, ok.checked); go.disabled = !!p; why.textContent = p; };
    note.addEventListener('input', check); ok.addEventListener('change', check);
    go.addEventListener('click', async () => {
      go.disabled = true; err.replaceChildren();
      try { await api('/recommendations/status', { method: 'POST', body: { id: d.id, range: d.range, status: to, note: note.value.trim(), confirm: true } }); close(); toast('Status saved'); reload(); }
      catch (e) { err.replaceChildren(h('div', { class: 'notice rc-bad-note' }, 'Not saved: ' + e.message)); check(); }
    });
    b.replaceChildren(h('p', {}, h('b', {}, d.title)), h('p', {}, `Status: ${R.STATUS_LABEL[d.status]} → ${R.STATUS_LABEL[to]}`), muted('This records your decision with your name in the audit history. It changes nothing on any host.'),
      note, h('label', { class: 'rc-check' }, ok, 'I have reviewed this change'), why, err, h('div', { class: 'row' }, go, h('button', { type: 'button', onclick: close }, 'Cancel')));
    check();
  });
}

// ------------------------------------------------------------------ response requests: review, type the target, confirm
function responsePanel(d, reload) {
  const offered = d.response.offered; const open = (a) => d.response.existing.find((x) => x.action === a.action && x.target === a.target && ['requested', 'approved'].includes(x.status));
  return card('Response actions',
    muted('The platform never carries out a response action. A request is recorded for approval; a person then does the work and records the result.'),
    d.response.existing_error ? h('div', { class: 'notice' }, d.response.existing_error) : null,
    offered.length ? h('ul', { class: 'rc-offers' }, offered.map((a) => { const x = open(a); return h('li', {}, h('div', {}, h('b', {}, a.label || a.action), ' · ', h('span', { class: 'mono' }, a.target_label || a.target), muted(`${a.impact === 'high' ? 'High impact: needs approval by a second person. ' : 'Low impact. '}${a.help || ''}`)),
      x ? h('span', { class: 'rc-open' }, link('#/response', `${x.action_id}: ${x.status}`)) : d.can.respond ? h('button', { type: 'button', onclick: () => requestDialog(d, a, reload) }, 'Review request…') : muted('Your role cannot request actions.')); })) : muted('No response action is offered for this recommendation. Follow the remediation steps.'),
    d.response.existing.filter((x) => !['requested', 'approved'].includes(x.status)).length ? muted('Earlier requests for these targets: ' + d.response.existing.filter((x) => !['requested', 'approved'].includes(x.status)).map((x) => `${x.action_id} (${x.status})`).join(', ')) : null);
}
function requestDialog(d, a, reload) {
  modal('Review the response request', (b, close) => {
    const reason = h('textarea', { rows: 3, maxlength: 1000, 'aria-label': 'Reason', placeholder: 'Why is this needed? (at least 10 characters)' });
    const typed = h('input', { type: 'text', 'aria-label': 'Type the target to confirm', autocomplete: 'off', spellcheck: 'false' }); const why = h('div', { class: 'muted small', 'aria-live': 'polite' }); const err = h('div', { role: 'alert' });
    const go = h('button', { type: 'button', class: 'danger' }, 'Record this request');
    const check = () => { const p = R.requestProblem(a.target, reason.value, typed.value); go.disabled = !!p; why.textContent = p; };
    reason.addEventListener('input', check); typed.addEventListener('input', check);
    go.addEventListener('click', async () => {
      go.disabled = true; err.replaceChildren();
      try {
        const out = await api('/recommendations/response', { method: 'POST', body: { id: d.id, range: d.range, action: a.action, target: a.target, reason: reason.value.trim(), confirm: typed.value } });
        close(); toast(`${out.action_id} recorded: ${out.status}`); if (!out.linked) toast(out.link_note); reload();
      } catch (e) { err.replaceChildren(h('div', { class: 'notice rc-bad-note' }, 'Not recorded: ' + e.message)); check(); }
    });
    b.replaceChildren(h('dl', { class: 'kv' }, [['Action', a.label || a.action], ['Target', h('span', { class: 'mono' }, a.target)], a.target_label && a.target_label !== a.target ? ['Host', a.target_label] : null, ['Impact', a.impact], ['What it involves', a.help || '—'], ['Because of', d.title]].filter(Boolean).flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)])),
      h('div', { class: 'notice' }, `This records a request. Nothing is changed on any system.${a.impact === 'high' ? ' Another authorised person must approve it before anyone acts.' : ''} Your name, reason and the target go into the audit history.`),
      reason, h('label', { class: 'rc-field' }, 'Type the target to confirm: ', h('span', { class: 'mono' }, a.target), typed), why, err, h('div', { class: 'row' }, go, h('button', { type: 'button', onclick: close }, 'Cancel')));
    check();
  });
}

// ------------------------------------------------------------------ AI hypotheses (optional, always marked)
const aiBusy = new Map(); const aiError = new Map(); const watching = new Set();
const panelOf = (id) => document.querySelector(`.rc-ai[data-rec="${CSS.escape(id)}"]`);
// The analysis runs on the server. While its recommendation is on screen, ask every few seconds whether it has finished, then read the page again.
async function watch(id, reload, every = 4000) {
  if (watching.has(id)) return; watching.add(id); let misses = 0;
  try {
    for (;;) {
      await new Promise((ok) => setTimeout(ok, every));
      if (!panelOf(id)) return;                                     // the analyst moved on: it keeps running and is shown when they come back
      let job;
      try { ({ job } = await api('/recommendations/ai-job?id=' + encodeURIComponent(id))); misses = 0; }
      catch (e) { if (e.status === 401) return; if (++misses < 5) continue; job = { state: 'failed', error: 'Could not check on the analysis: ' + e.message + '. Reload the page to see whether it finished.' }; }
      if (job && job.state === 'running') continue;
      aiBusy.delete(id); if (job && job.state === 'failed') aiError.set(id, job.error); else aiError.delete(id);
      if (panelOf(id)) reload();
      return;
    }
  } finally { watching.delete(id); }
}
function aiPanel(d, c, reload) {
  // what the server says is running or has failed, also after leaving the page or reloading it
  if (d.ai_job && !d.aiSeen) {
    d.aiSeen = true;
    if (d.ai_job.state === 'running') aiBusy.set(d.id, true);
    else { aiBusy.delete(d.id); if (d.ai_job.state === 'failed') aiError.set(d.id, d.ai_job.error); else aiError.delete(d.id); }
  }
  if (aiBusy.has(d.id)) setTimeout(() => watch(d.id, reload), 0);
  const a = d.ai; const refText = (r) => { const l = (a.evidence_lines || []).find((x) => x.ref === r); return l ? l.text : 'Evidence line not stored'; };
  const refs = (list) => h('span', { class: 'rc-refs' }, list.map((r) => h('span', { class: 'tag', title: refText(r) }, r)));
  const run = async () => {
    aiBusy.set(d.id, true); aiError.delete(d.id); d.ai_job = null; redraw();
    try {
      const out = await api('/recommendations/analyze', { method: 'POST', body: { id: d.id, range: c.range } });
      if (out.status === 'running') { watch(d.id, reload); return; }
      if (out.status !== 'ok') aiError.set(d.id, out.error); else { d.ai = out.ai; if (!out.saved) aiError.set(d.id, out.save_note); }
    } catch (e) { aiError.set(d.id, 'The analysis could not be requested: ' + e.message); }
    aiBusy.delete(d.id); redraw();
  };
  const box = card('AI analysis'); box.classList.add('rc-ai'); box.dataset.rec = d.id;
  // only the panel of THIS recommendation is redrawn: a slow answer must never appear on another one that was opened in the meantime
  const redraw = () => { const live = panelOf(d.id); if (live) live.replaceWith(aiPanel(d, c, reload)); };
  const body = box.lastChild;
  const button = d.can.ai && d.ai_enabled ? h('button', { type: 'button', disabled: aiBusy.has(d.id), onclick: run }, aiBusy.has(d.id) ? 'Asking the local model…' : a ? 'Generate again' : 'Generate AI hypotheses') : null;
  body.append(h('div', { class: 'notice rc-ai-note' }, 'AI-generated text is a hypothesis, not a finding. It does not change the severity, status or blast radius, and cannot take any action. Statements that name things outside the evidence are removed; that check cannot catch every mistake.'));
  if (aiBusy.has(d.id)) body.append(loading('A local model can take a few minutes. You can leave this page: the analysis keeps running and appears here when it is done.'));
  if (aiError.has(d.id)) body.append(h('div', { class: 'notice rc-bad-note', role: 'alert' }, aiError.get(d.id)));
  if (a) {
    const r = a.result;
    body.append(...[a.stale ? h('div', { class: 'notice rc-warn' }, 'Out of date: the evidence has changed since this was generated.') : null,
      muted(`Model ${a.model} · ${when(a.ts)} · requested by ${a.user}`), r.summary ? h('p', {}, r.summary) : null,
      h('h4', {}, 'Hypotheses to test ', h('span', { class: 'badge rc-hypo' }, 'AI hypothesis')), r.hypotheses.length ? h('ul', { class: 'rc-list' }, r.hypotheses.map((x) => h('li', {}, x.text, ' ', refs(x.refs)))) : muted('None passed the evidence checks.'),
      h('h4', {}, 'Possible impact ', h('span', { class: 'badge rc-hypo' }, 'AI estimate')), r.potential_impact.length ? h('ul', { class: 'rc-list' }, r.potential_impact.map((x) => h('li', {}, x.text, ' ', refs(x.refs)))) : muted('None passed the evidence checks.'),
      r.checks.length ? h('div', {}, h('h4', {}, 'Suggested checks'), listOf(r.checks, '')) : null, r.uncertainty ? h('div', {}, h('h4', {}, 'What the model is unsure about'), h('p', {}, r.uncertainty)) : null,
      h('details', {}, h('summary', {}, 'Evidence lines the model was given'), h('ol', { class: 'rc-lines' }, (a.evidence_lines || []).map((l) => h('li', {}, h('b', {}, l.ref + ' '), l.text)))),
      a.dropped.length ? h('details', {}, h('summary', {}, `${R.plural(a.dropped.length, 'note')} on removed or unused statements`), listOf(a.dropped, '')) : null].filter(Boolean));
  } else if (!aiBusy.has(d.id)) body.append(muted(!d.ai_enabled ? 'AI analysis is turned off on this server. The recommendation above does not depend on it.' : !d.can.ai ? 'No AI analysis yet. Your role cannot request one.' : 'No AI analysis yet. It is optional: everything above works without it.'));
  if (button) body.append(h('div', { class: 'row' }, button));
  return box;
}

const historyPanel = (d) => card('History', d.history_error ? h('div', { class: 'notice' }, d.history_error) : null, !d.status_store.available ? muted('History is not available: ' + d.status_store.reason) : d.history.length
  ? table([{ label: 'When', cls: 'nw', render: (x) => when(x.ts) }, { label: 'Who', render: (x) => `${x.user} (${x.role})` }, { label: 'What', render: (x) => (x.action === 'status' ? `Status → ${R.STATUS_LABEL[x.status] || x.status}` : x.action === 'response_request' ? `${R.HISTORY_LABEL[x.action]}: ${x.data.action_id} ${x.data.action} ${x.data.target}` : R.HISTORY_LABEL[x.action] || x.action) }, { label: 'Note', cls: 'wide', render: (x) => x.note || '—' }], d.history)
  : muted('Nothing has been recorded yet.'), muted('Every change here is also written to the platform audit log (Administration > Audit log).'));

// ------------------------------------------------------------------ the findings behind a vulnerable package, and the guided analysis of each
let modelCheck = null;
function modelLine() {
  const box = h('div', { class: 'muted small', role: 'status' }, 'Checking the local AI model…');
  (modelCheck || (modelCheck = api('/ai/model-check'))).then((m) => box.replaceChildren(h('span', { class: 'badge ' + (m.state === 'ready' ? 'b-ok' : 'b-medium') }, m.state === 'ready' ? 'AI model ready' : 'AI model not ready'), ' ', m.message + (m.model ? ` Model: ${m.model}.` : '')))
    .catch((e) => { modelCheck = null; box.replaceChildren('The AI model could not be checked: ' + e.message + ' Findings, steps and sources do not depend on it.'); });
  return box;
}
function findingsPanel(d, ui) {
  const f = d.findings; const space = h('div', { class: 'rc-findingspace' });
  const open = async (x) => {
    space.replaceChildren(loading('Reading the finding, its host and the official sources…'));
    const reload = () => open(x);
    try { space.replaceChildren(findingView(await api('/remediation/' + encodeURIComponent(x.finding_id)), ui, reload)); space.scrollIntoView({ block: 'nearest' }); }
    catch (e) { space.replaceChildren(errBox(e, reload)); }
  };
  const cols = [
    { label: 'Host', render: (x) => link('#/assets?asset=' + encodeURIComponent(x.asset_id), x.host) },
    { label: 'Vulnerability', render: (x) => h('span', { class: 'mono' }, x.cve_id) }, { label: 'Severity', render: (x) => h('span', {}, sevBadge(x.severity), x.exploit_known ? h('span', { class: 'badge b-high', title: 'The vulnerability feed marks it as exploited in real attacks' }, 'known exploited') : null) },
    { label: 'Installed', render: (x) => x.installed }, { label: 'Fixed in', render: (x) => x.fixed_version || h('span', { class: 'muted' }, 'none listed') },
    { label: 'Exposure', render: (x) => h('span', { title: x.exposure.text }, x.exposure.state === 'listening' ? 'Listening ' + x.exposure.ports.join(', ') : x.exposure.state === 'no_match' ? 'No listener with that name' : 'Unknown') },
    { label: 'Last detected', cls: 'nw', render: (x) => (x.last_seen ? when(x.last_seen) : 'Not recorded') },
    { label: '', render: (x) => h('button', { type: 'button', onclick: () => open(x) }, 'Analyse') }];
  return card('Findings behind this recommendation',
    muted('One row per host and vulnerability, from the latest stored scan. "Analyse" opens the evidence, official sources, ordered steps and optional AI explanation for that finding. Nothing on this page changes a host.'),
    modelLine(),
    f.error ? h('div', { class: 'notice rc-warn', role: 'alert' }, f.error) : !f.rows.length ? empty('No open finding', 'These findings may have been resolved by a later scan. Reload the page.') : table(cols, f.rows),
    f.limited ? muted('Only the first 200 findings are listed. Use the Vulnerabilities page for the rest.') : null, space);
}
