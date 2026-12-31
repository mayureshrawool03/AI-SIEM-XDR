// Integrity Monitoring: monitoring status per host, and one page per file change. The charts and lists of the earlier page stay in app.js.
import { h, api, table, empty, section, modal, toast } from './lib.js';
import * as I from './integrity.js';
import { badge, sevBadge, card, muted, listOf, when, hostTag } from './labels.js';
import { guidancePanel } from './guidancepanel.js';
import { safeLink } from './recommendations.js';

const band = (l) => (l >= 13 ? 'critical' : l >= 10 ? 'high' : l >= 7 ? 'medium' : l > 0 ? 'low' : '');
const short = (v, n = 16) => (v ? String(v).slice(0, n) + (String(v).length > n ? '…' : '') : 'not recorded');

export function monitoringPanel(f, ui) {
  const body = h('div', {});
  section(body, () => api(`/fim/monitoring?${new URLSearchParams(Object.entries({ asset: f.asset, demo: f.demo }).filter(([, v]) => v))}`), (d) => {
    const hosts = I.sortHosts(d.hosts);
    return h('div', {}, d.notes.map((n) => h('div', { class: 'notice rc-warn' }, n)), h('div', { class: 'notice', role: 'note' }, I.coverageSentence(hosts)),
      h('div', { class: 'rc-badges' }, Object.entries(d.counts).map(([k, n]) => badge(I.stateTone(k), `${(d.states[k] || {}).label || k}: ${n}`, (d.states[k] || {}).help))),
      hosts.length ? table([
        { label: 'Host', render: (x) => hostTag({ id: x.asset_id, name: x.hostname }, safeLink) },
        { label: 'Monitoring', cls: 'wide', render: (x) => h('div', {}, badge(I.stateTone(x.state), x.label), muted(x.why), x.problems.map((p) => muted('• ' + p)), (x.notes || []).map((p) => muted(p))) },
        { label: 'Last reported scan', render: (x) => (x.last_scan ? h('div', {}, when(x.last_scan), x.interval_s ? muted(`every ${Math.round(x.interval_s / 60) || 1} min`) : null) : 'Not reported') },
        { label: 'Monitored paths', cls: 'wide', render: (x) => (x.paths.length ? h('div', {}, x.paths.slice(0, 8).map((p) => h('div', { class: 'small' }, h('span', { class: 'mono' }, p.path), ` ${I.PATH_STATE[p.state] || p.state}, ${p.files} file(s)`)), x.paths.length > 8 ? muted(`+${x.paths.length - 8} more`) : null) : muted('The agent does not report its paths.')) },
        { label: 'Files / with baseline', render: (x) => `${x.files ?? 'unknown'} / ${x.baseline_paths ?? 'unknown'}` },
        { label: 'Changes (7 d)', render: (x) => (x.changes_7d === null ? 'unknown' : x.changes_7d ? h('a', { href: ui.href('fim', { asset: x.asset_id, tab: 'changes', range: '7d' }) }, String(x.changes_7d)) : '0 recorded') },
        { label: 'Newest record', render: (x) => when(x.newest_record) }], hosts) : empty('No monitored host', 'Enroll an agent with file integrity monitoring enabled.'),
      h('p', { class: 'muted small' }, 'Configuration integrity: Docker and Kubernetes settings are checked separately and have no stored baseline. ', d.config ? `${d.config.critical_high} critical or high check result(s) in 7 days. ` : 'Their results could not be read. ', h('a', { href: ui.href('sca') }, 'Configuration Assessment ›')));
  });
  return card('Monitoring status by host', body);
}

export function changePage(f, ui) {
  const id = String(f.change || '').slice(0, 120); const body = h('div', {});
  const out = h('div', { class: 'rc rc-detail' }, h('a', { href: ui.href('fim', { range: f.range }) }, '← Integrity Monitoring'), ui.header('File change', 'What was observed, what was expected, and what to do next. KAVACH never reverts a file or changes a host.'), body);
  const run = section(body, () => api('/fim/change/' + encodeURIComponent(id)), (d) => view(d, ui, () => run()), 'No data.', 'Reading the change, its baseline and related alerts…');
  return out;
}

function view(d, ui, reload) {
  const c = d.change; const base = '/fim/change/' + encodeURIComponent(c.event_id); const [tone, label] = I.reviewInfo(d.review.unavailable ? 'unavailable' : d.review.status);
  const head = h('header', { class: 'rc-head' }, h('div', { class: 'rc-badges' }, sevBadge(band(c.severity)), badge('b-medium', c.change_type), badge(tone, label, ((d.review_labels || {})[d.review.status] || {}).help), c.synthetic ? badge('b-muted', 'demo data') : null),
    h('h2', { class: 'mono' }, c.path), h('div', { class: 'row rm-links' }, hostTag({ id: c.asset_id, name: c.hostname || c.asset_id }, safeLink), h('span', {}, when(c.ts)), h('a', { href: safeLink('#/event?index=events&id=' + encodeURIComponent(c.event_id)) }, 'Source event')),
    d.review.by ? muted(`Marked ${label} by ${d.review.by}, ${when(d.review.ts)}${d.review.note ? ': ' + d.review.note : ''}`) : muted(((d.review_labels || {}).unknown || {}).help || ''),
    d.unavailable.length ? h('div', { class: 'notice rc-warn' }, `Could not be read: ${d.unavailable.join(', ')}.`) : null,
    d.can.review && d.saveable ? h('div', { class: 'row' }, h('button', { type: 'button', onclick: () => reviewDialog(d, base, reload) }, 'Record a review…')) : muted(!d.can.review ? 'Your role cannot record a review.' : 'Reviews cannot be saved: ' + d.save_note));
  const value = (label_, now, base_) => h('tr', {}, h('th', { scope: 'row' }, label_), h('td', { class: 'mono' }, short(now, 24)), h('td', { class: 'mono' }, d.baseline ? short(base_, 24) : 'no baseline'));
  const b = d.baseline || {};
  const compare = card('Observed value and expected baseline', h('div', { class: 'rc-badges' }, badge({ matches: 'b-low', differs: 'b-high' }[d.comparison.state] || 'b-medium', d.comparison.label)), h('p', {}, d.comparison.text), d.comparison.differences.length ? listOf(d.comparison.differences, '') : null,
    h('div', { class: 'tablewrap' }, h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'Property'), h('th', {}, c.change_type === 'deleted' ? 'Last observed before deletion' : 'Observed after this change'), h('th', {}, d.baseline ? 'First baseline record' : 'Expected'))), h('tbody', {},
      value('SHA-256', c.change_type === 'deleted' ? c.old_sha256 : c.new_sha256, b.new_sha256), value('Size (bytes)', c.change_type === 'deleted' ? c.old_size : c.new_size, b.new_size), value('Permissions', c.change_type === 'deleted' ? c.old_mode : c.new_mode, b.new_mode), value('Owner', c.change_type === 'deleted' ? c.old_owner : c.new_owner, b.new_owner)))),
    h('h4', {}, 'What this change record shows'), listOf(d.observed, ''), muted(d.baseline ? `Baseline recorded ${when(d.baseline.ts)}. A baseline is what the first scan found, not proof that it was correct.` : 'A missing baseline does not mean the file is as expected.'),
    muted(c.attribution === 'owner_only' ? 'Who or what made the change is not recorded (only the file owner is known). File contents are never collected.' : `Attribution: ${c.attribution}${c.process ? ', process ' + c.process : ''}.`));
  const related = card('Related alerts and incidents', d.alerts.length ? h('ul', { class: 'rc-list' }, d.alerts.map((a) => h('li', {}, h('a', { href: safeLink('#/event?index=alerts&id=' + encodeURIComponent(a.alert_id)) }, a.description), ` (level ${a.level}, ${a.rule_id})`))) : muted(d.unavailable.includes('related alerts') ? 'Related alerts could not be read.' : 'No alert was raised from this change. Changes below the alert level raise none.'),
    d.incidents.length ? h('ul', { class: 'rc-list' }, d.incidents.map((i) => h('li', {}, h('a', { href: safeLink('#/incidents?status=all&range=90d&open=' + encodeURIComponent(i.incident_id)) }, `${i.incident_id}: ${i.title}`), ' ', sevBadge(i.severity)))) : muted(d.unavailable.includes('related incidents') ? 'Incidents could not be read.' : 'No incident contains these alerts.'));
  const guide = card('Investigation and recovery', h('div', { class: 'rc-two' }, h('section', {}, h('h4', {}, 'Investigate'), listOf(d.guidance.investigate, '')), h('section', {}, h('h4', {}, 'Recover (only after investigating)'), listOf(d.guidance.recover, ''))), muted('General guidance. Nothing is reverted or changed automatically.'));
  const history = card('History of this path', table([{ label: 'Time', render: (e) => when(e.ts) }, { label: 'Record', render: (e) => (Number(e.is_baseline) ? 'baseline' : e.change_type) }, { label: 'SHA-256', render: (e) => h('span', { class: 'mono' }, short(e.new_sha256 || e.old_sha256, 12)) }, { label: 'Permissions', render: (e) => e.new_mode || e.old_mode || '—' }, { label: 'Owner', render: (e) => e.new_owner || e.old_owner || '—' },
    { label: '', render: (e) => (Number(e.is_baseline) || e.event_id === c.event_id ? (e.event_id === c.event_id ? muted('this change') : '') : h('a', { href: ui.href('fim', { change: e.event_id }) }, 'Open')) }], d.history));
  return h('div', {}, head, compare, related, guide, guidancePanel(base, d, reload), history);
}

function reviewDialog(d, base, reload) {
  modal('Record a review of this change', (b, close) => {
    const sel = h('select', { 'aria-label': 'Review result' }, ['approved', 'unexplained', 'unknown'].map((s) => h('option', { value: s }, d.review_labels[s].label)));
    const note = h('textarea', { rows: 3, maxlength: 1000, 'aria-label': 'Note', placeholder: 'Change ticket, who approved it, or what was checked' }); const ok = h('input', { type: 'checkbox' }); const why = h('div', { class: 'muted small', 'aria-live': 'polite' }); const err = h('div', { role: 'alert' }); const go = h('button', { type: 'button', class: 'primary' }, 'Record the review');
    const check = () => { const p = I.reviewProblem(sel.value, note.value, ok.checked); go.disabled = !!p; why.textContent = p; };
    for (const el of [sel, note, ok]) el.addEventListener('input', check); ok.addEventListener('change', check);
    go.addEventListener('click', async () => { go.disabled = true; err.replaceChildren(); try { await api(base + '/review', { method: 'POST', body: { status: sel.value, note: note.value.trim(), confirm: true } }); close(); toast('Review recorded'); reload(); } catch (e) { err.replaceChildren(h('div', { class: 'notice rc-bad-note' }, 'Not recorded: ' + e.message)); check(); } });
    b.replaceChildren(h('p', { class: 'mono' }, d.change.path), muted('This records your judgement with your name in the audit history. It does not change the file, the alert or the baseline.'), sel, note, h('label', { class: 'rc-check' }, ok, 'I have reviewed this change'), why, err, h('div', { class: 'row' }, go, h('button', { type: 'button', onclick: close }, 'Cancel')));
    check();
  });
}
