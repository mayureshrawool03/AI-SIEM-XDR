// Guided remediation of ONE vulnerability finding. Verified data, general guidance and AI suggestions are kept visibly apart. Nothing on this page changes a host.
import { h, api, empty, section, modal, toast, table } from './lib.js';
import * as R from './remediation.js';
import { badge, sevBadge, statusBadge, card, muted, listOf, when, hostTag } from './labels.js';
import { guidancePanel } from './guidancepanel.js';
import { planCard, sourcesCard } from './planview.js';
import { safeLink } from './recommendations.js';

export function remediationPage(f, ui) {
  const id = String(f.id || '').slice(0, 120); const body = h('div', {});
  const out = h('div', { class: 'rc rc-detail rm' }, h('a', { href: ui.href('vulnerabilities') }, '← Vulnerabilities'), ui.header('Guided remediation', 'Step by step, from the stored finding. KAVACH does not patch, configure or run anything.'), body);
  if (!id) { body.append(h('div', { class: 'panel' }, empty('No finding is selected', 'Open a finding on the Vulnerabilities page and choose "Guided remediation".'))); return out; }
  const run = section(body, () => api('/remediation/' + encodeURIComponent(id)), (d) => findingView(d, ui, () => run()), 'No data.', 'Reading the finding, the host and the latest inventory…');
  return out;
}

/** the finding workspace: also embedded in the Recommendations page for a vulnerable package */
export function findingView(d, ui, reload) {
  const x = d.finding; const p = d.plan; const base = '/remediation/' + encodeURIComponent(x.finding_id);
  const head = h('header', { class: 'rc-head' }, h('div', { class: 'rc-badges' }, sevBadge(x.severity), statusBadge(x.status, x.status !== 'resolved'), Number(x.exploit_known) ? badge('b-high', 'known exploited') : null, x.synthetic ? badge('b-muted', 'demo data') : null),
    h('h2', {}, `${x.cve_id} in ${x.package}`), h('p', {}, p.explanation), x.description ? h('p', {}, x.description) : null,
    h('div', { class: 'row rm-links' }, hostTag({ id: x.asset_id, name: d.asset.hostname || x.hostname || x.asset_id }, safeLink), h('a', { href: safeLink('#/vulnerabilities?q=' + encodeURIComponent(x.package) + '&status=all') }, 'All findings for this package'), h('a', { href: safeLink('#/recommendations?range=30d&id=' + d.recommendation_id) }, 'Recommendation for this package'),
      h('a', { href: safeLink('#/package?name=' + encodeURIComponent(x.package)) }, 'Package page')),
    d.can.status ? h('div', { class: 'row' }, h('button', { type: 'button', onclick: () => statusDialog(d, reload) }, 'Change remediation status…')) : muted('Your role cannot change the status of a finding.'));
  const stale = ['stale', 'none', 'unavailable'].includes(p.inventory_check.state) ? h('div', { class: 'notice rc-warn', role: 'status' }, p.inventory_check.text) : null;
  const verified = card('Verified product data', muted('Each line restates a stored record. The numbers are what the AI explanation cites.'),
    table([{ label: 'Ref', cls: 'nw', render: (r) => h('span', { class: 'mono' }, r.ref) }, { label: 'What', cls: 'nw', key: 'label' }, { label: 'Value', cls: 'wide', key: 'value' }, { label: 'From', render: (r) => h('span', { class: 'muted small' }, r.source) }], p.facts),
    h('div', { class: 'rc-unknown' }, h('h4', {}, 'Uncertain or missing'), listOf(p.unknown, 'Nothing further is listed.')));
  const send = (what) => (body) => api(`${base}/${what}`, { method: 'POST', body });
  const steps = planCard(p.steps, d, { mark: (step, state) => send('step')({ step, state }) }, reload);
  const official = sourcesCard(d.sources, d, { retrieve: () => send('sources')({}) }, reload);
  const alternatives = card('If you cannot patch yet', p.alternatives.length ? h('ul', { class: 'rm-alt' }, p.alternatives.map((a) => h('li', {}, badge('b-medium', a.label), ' ', a.text, muted('Limitation: ' + a.limit)))) : h('div', { class: 'notice' }, p.mitigation_note));
  const cites = card('Advisories and references', p.citations.length ? h('ul', { class: 'rc-list' }, p.citations.map((c) => h('li', {}, h('a', { href: c.url, target: '_blank', rel: 'noopener noreferrer' }, c.url), ' ', badge(c.authoritative ? 'b-ok' : 'b-muted', c.label)))) : muted('No reference link is stored for this finding. None is made up.'),
    muted('Links come from the vulnerability feed. They open an external site; KAVACH has not checked their current content.'));
  const b = d.blast;
  const group = (title, items, none) => h('div', {}, h('h5', {}, `${title} (${items.length})`), items.length ? h('ul', { class: 'rc-entities' }, items.map((e) => h('li', {}, h('div', {}, e.id && title.includes('osts') ? h('a', { href: safeLink('#/assets?asset=' + encodeURIComponent(e.id)) }, e.name) : e.name), (e.why || []).slice(0, 2).map((w) => muted(w))))) : muted(none));
  const blast = card('Affected assets and blast radius', d.blast_error || !b ? h('div', { class: 'notice rc-warn' }, d.blast_error || 'Not available.') : [h('div', { class: 'rc-two' },
    h('section', { class: 'rc-side rc-known' }, h('h4', {}, 'Known: has this vulnerability'), group('Hosts', b.known.hosts, 'None.')),
    h('section', { class: 'rc-side rc-potential' }, h('h4', {}, 'Possible (estimate)'), muted('A connection or listening service shows a path, not that anything spread.'), group('Connected hosts', b.potential.hosts, 'No further connected host was found. This does not prove there is none.'), group('Other services on affected hosts', b.potential.services, 'None known.'))),
    h('div', { class: 'rc-unknown' }, h('h4', {}, 'What is unknown'), listOf(b.unknown, 'Nothing further is listed.'))]);
  const history = card('Detection and status history', d.history.unavailable ? h('div', { class: 'notice rc-warn' }, 'The history could not be read.') : [d.history.detections.length ? table([{ label: 'Scan that detected it', render: (e) => when(String(e.ts).replace(' ', 'T') + 'Z') }, { label: 'Installed', key: 'installed' }], d.history.detections) : muted('No detection record is stored.'),
    d.history.statuses.length ? table([{ label: 'When', render: (e) => when(String(e.updated_ts).replace(' ', 'T') + 'Z') }, { label: 'Status', key: 'status' }, { label: 'By', key: 'updated_by' }, { label: 'Note', cls: 'wide', key: 'note' }], d.history.statuses) : muted('Nobody has changed the status.')]);
  return h('div', {}, head, stale, verified, steps, official, alternatives, cites, blast, guidancePanel(base, d, reload), history);
}

/** the review step of a status change: what changes, a note, and a confirmation. The API requires it and writes the audit entry */
export function statusDialog(d, reload) {
  const x = d.finding; const current = x.manual_status || 'open';
  modal('Review the status change', (b, close) => {
    const sel = h('select', { 'aria-label': 'New status' }, R.STATUSES.map((s) => h('option', { value: s, selected: s === current }, s.replace(/_/g, ' '))));
    const note = h('textarea', { rows: 3, maxlength: 1000, 'aria-label': 'Note', placeholder: 'Reason, change ticket, how it was verified, or review date' }); const ok = h('input', { type: 'checkbox' }); const why = h('div', { class: 'muted small', 'aria-live': 'polite' }); const err = h('div', { role: 'alert' });
    const go = h('button', { type: 'button', class: 'primary' }, 'Record this status');
    const check = () => { const pr = R.statusProblem(sel.value, note.value, ok.checked, current); go.disabled = !!pr; why.textContent = pr; };
    for (const el of [sel, note, ok]) el.addEventListener('input', check); ok.addEventListener('change', check);
    go.addEventListener('click', async () => { go.disabled = true; err.replaceChildren(); try { await api(`/vuln/findings/${encodeURIComponent(x.finding_id)}/status`, { method: 'POST', body: { status: sel.value, note: note.value.trim(), confirm: true } }); close(); toast('Status recorded'); reload(); } catch (e) { err.replaceChildren(h('div', { class: 'notice rc-bad-note' }, 'Not recorded: ' + e.message)); check(); } });
    b.replaceChildren(h('p', {}, h('b', {}, `${x.cve_id} · ${x.package} on ${x.hostname || x.asset_id}`)), muted(`Current status: ${x.status}. This records your decision in the audit history. It changes nothing on the host, and it is not verification of a fix.`), sel, note, h('label', { class: 'rc-check' }, ok, 'I have reviewed this change'), why, err, h('div', { class: 'row' }, go, h('button', { type: 'button', onclick: close }, 'Cancel')));
    check();
  });
}
