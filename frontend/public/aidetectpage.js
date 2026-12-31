// AI Detections tab: detector status, why each host was scanned / skipped / could not be assessed, coverage with definitions and a time range, scan windows, quality metrics and the
// findings to review. Every figure comes from the API; nothing here is computed from a guess. Nothing on this tab changes an alert, a rule, a status or a host.
import { h, api, qs, table, empty, section, ftime, stat, demoTag, ent, pager, num } from './lib.js';
import * as D from './aidetect.js';

const badge = (cls, text, title) => h('span', { class: 'badge ' + cls, title: title || null }, text);
const card = (title, ...kids) => h('div', { class: 'panel' }, h('h3', {}, title), h('div', {}, ...kids));
const muted = (t) => h('div', { class: 'muted small' }, t);
const notice = (t, warn) => h('div', { class: 'notice', role: 'status', style: warn ? {} : { borderLeftColor: 'var(--accent)' } }, t);
const when = (iso) => (iso ? ftime(String(iso).replace('T', ' ').replace('Z', '')) : 'never recorded');
const toneOf = (t) => ({ 'b-ok': 'ok', 'b-critical': 'crit', 'b-medium': 'med', 'b-muted': 'none' }[t] || 'none');

/** ui: { setF, openFinding(id, done), riskClass, reviewBadge, refresh } supplied by the console, so the drawer and the page share one review workflow */
export function aiDetectionsPage(f, ui) {
  const c = D.filtersOf(f); const out = h('div', { 'data-aidetect': '1' });
  const rangeBar = h('span', { class: 'seg', role: 'group', 'aria-label': 'Time range' }, D.RANGES.map(([v, l]) => h('button', { 'aria-pressed': c.range === v ? 'true' : 'false', title: l, onclick: () => ui.setF({ range: v === D.DEFAULT_RANGE ? '' : v, hoff: '', offset: '' }) }, v)));
  out.append(h('div', { class: 'toolbar', role: 'search' }, h('label', {}, 'Time range', rangeBar), h('span', { class: 'muted small' }, 'The range applies to the coverage, the host states, the scan windows, the quality figures and the findings below.')));
  const statusBox = h('div', {}), coverBox = h('div', {}), hostsBox = h('div', {}), winBox = h('div', {}), metBox = h('div', {}), listBox = h('div', {});
  out.append(statusBox, coverBox, hostsBox, winBox, metBox, listBox);

  // one reading feeds the status, the coverage and the hosts, so they cannot disagree with one another
  let pending = null; const read = () => (pending ||= api('/ai/detect/status' + qs({ range: c.range, state: c.state, q: c.q, limit: 25, offset: c.hoff, demo: f.demo })));
  section(statusBox, read, (d) => statusView(d, c, ui), 'Detector status is not available.', 'Reading the detector status…');
  section(coverBox, read, (d) => coverageView(d, c, ui), 'Coverage is not available.', 'Reading coverage…');
  section(hostsBox, read, (d) => hostsView(d, c, ui), 'No hosts.', 'Classifying hosts…');
  winBox.append(windowsView(c));
  section(metBox, () => api('/ai/detect/metrics' + qs({ days: { '24h': 1, '7d': 7, '30d': 30 }[c.range], demo: f.demo })), (m) => metricsView(m, c), 'Quality figures are not available.', 'Reading quality figures…');
  findingsView(listBox, c, f, ui);
  return out;
}

// ------------------------------------------------------------------ detector status
function statusView(d, c, ui) {
  const t = d.detector; const m = t.model; const lr = t.last_run;
  const rows = [
    ['Mode', t.mode ? `${t.mode}${t.enabled ? '' : ' (detector not running)'}` : 'unknown (the AI service did not answer)'],
    ['Model', m.configured ? `${m.configured}${m.configured !== m.expected ? ` (the project standard is ${m.expected})` : ''}` : 'not reported'],
    ['Ollama', m.reachable === null ? 'not checked (no answer from the AI service)' : m.reachable ? (m.present === false ? 'reachable, but the model is not installed' : 'reachable, model installed') : 'NOT reachable'],
    ['Last scan', lr ? `${when(lr.ts)} (${D.ageText(lr.ts)}) · ${lr.outcome.replace(/_/g, ' ')}` : 'no scan recorded'],
    ['Last successful scan', t.last_successful_run ? `${when(t.last_successful_run)} (${D.ageText(t.last_successful_run)})` : 'none recorded'],
    ['Last window judged by the model', t.last_judged_at ? `${when(t.last_judged_at)} (${D.ageText(t.last_judged_at)})` : 'no window has been judged by the model'],
    ['Last successful model reply', m.last_ok ? `${when(m.last_ok)} (this service run)` : 'none since the AI service started'],
    ['Next scan expected', t.next_scan_expected ? when(t.next_scan_expected) : 'unknown'],
  ];
  return h('div', {},
    h('div', { class: 'notice', role: 'status', style: { borderLeftColor: t.tone === 'b-ok' ? 'var(--ok, var(--accent))' : t.tone === 'b-critical' ? 'var(--sev-critical)' : undefined } }, badge(t.tone, t.label), ' ', t.text, t.action ? h('div', { class: 'small' }, h('b', {}, 'What to do: '), t.action) : null),
    (d.notes || []).length ? notice(d.notes.join(' '), true) : null,
    h('h3', {}, 'Detector status'), h('dl', { class: 'kv' }, rows.flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)])),
    t.last_error ? h('div', { class: 'callout warn', role: 'alert' }, h('b', {}, 'Last error '), `${when(t.last_error.at)}. `, t.last_error.text, t.last_error.detail ? h('div', { class: 'mono small' }, t.last_error.detail) : null) : h('div', { class: 'muted small' }, 'No scan error is recorded.'),
    lr ? h('div', { class: 'muted small' }, `Last scan: ${num(lr.candidates)} host${lr.candidates === 1 ? '' : 's'} had enough events, ${num(lr.scans)} window${lr.scans === 1 ? '' : 's'} recorded, ${num(lr.below_threshold)} below the threshold, ${num(lr.cold_start)} on hosts still building history, ${num(lr.deferred)} deferred, ${num(lr.model_calls)} model call${lr.model_calls === 1 ? '' : 's'}, ${num(lr.model_errors)} model error${lr.model_errors === 1 ? '' : 's'}, ${num(lr.invalid_responses)} rejected repl${lr.invalid_responses === 1 ? 'y' : 'ies'}, ${num(lr.findings)} finding${lr.findings === 1 ? '' : 's'}${lr.deduplicated ? `, ${lr.deduplicated} duplicate${lr.deduplicated === 1 ? '' : 's'} not stored` : ''}, ${(lr.duration_ms / 1000).toFixed(1)} s.`) : null,
    h('details', {}, h('summary', {}, 'Settings the detector runs with'), h('div', {}, muted(d.detector.config_from_service ? 'Read from the running AI service. They are changed with the listed environment variables (the siem-config ConfigMap or .env) and need a restart of the ai service.' : 'The AI service did not report its settings; these are the defaults and may not match what is running.'),
      table([{ label: 'Setting', render: (x) => h('b', {}, x.name) }, { label: 'Value', render: (x) => String(x.value) }, { label: 'Environment variable', render: (x) => h('span', { class: 'mono small' }, x.env) }, { label: 'Meaning', key: 'what' }],
        Object.entries(t.config).map(([k, v]) => ({ name: k.replace(/_/g, ' '), value: v.value, env: v.env, what: SETTING_HELP[k] || '' }))))),
    h('details', {}, h('summary', {}, 'How to check Ollama and the model'), h('div', {}, muted('Run these on the cluster or host that runs the platform.'), h('dl', { class: 'kv' }, D.CHECK_HELP.flatMap(([k, v]) => [h('dt', {}, k), h('dd', { class: 'mono small' }, v)])))),
    h('details', {}, h('summary', {}, 'What the detector compares and what a finding means'), h('div', {}, h('p', {}, d.what_it_compares.summary), h('h4', {}, 'Signals it uses'), h('ul', { class: 'plain' }, d.what_it_compares.signals.map((x) => h('li', {}, x))),
      h('h4', {}, 'Steps'), h('ol', { class: 'plain' }, d.what_it_compares.steps.map((x) => h('li', {}, x))), h('p', {}, h('b', {}, 'What a finding means. '), d.what_it_compares.meaning), notice(d.detector.shadow_note))));
}
const SETTING_HELP = { interval_s: 'Seconds between scans.', window_min: 'Minutes of recent events compared with history.', baseline_days: 'Days of the same host\'s history used as its normal.', min_score_pct: 'A window must score at least this to be sent to the model.',
  min_events: 'A host needs at least this many events in the scan window to be scanned.', max_assets: 'Hosts considered per scan (the busiest first).', max_per_scan: 'Model calls per scan; extra unusual windows are deferred.', cooldown_s: 'Seconds before a host is sent to the model again unless it gets clearly worse.',
  min_history_hours: 'Hours with data a host needs before its windows can be called unusual (until then: "building history").', min_history_events: 'Events in its history a host needs for the same.', cold_factor: 'Scores of hosts still building history are multiplied by this.' };

// ------------------------------------------------------------------ coverage
function coverageView(d, c, ui) {
  const cov = d.coverage; const defs = cov.definitions; const tile = (label, value, def, tone) => h('div', {}, stat(label, value === null ? 'unknown' : num(value), { sub: def, tone }));
  const why = D.zeroExplanation(cov, d.detector);
  return h('div', { class: 'panel' }, h('h3', {}, `Coverage: ${D.RANGES.find((r) => r[0] === c.range)[1].toLowerCase()}`), h('div', {},
    muted(`From ${when(d.window.from)} to ${when(d.window.to)}. Hosts are counted as of now; windows, findings and reviews are counted inside the range.`),
    h('div', { class: 'stats' }, tile('Hosts in the inventory', cov.hosts, defs.hosts, 'info'), tile('Hosts scanned', cov.scan_data_available ? cov.hosts_scanned : null, defs.hosts_scanned, 'info'), tile('Windows checked', cov.scan_data_available ? cov.windows_checked : null, defs.windows_checked, 'info'),
      tile('Findings', cov.findings, defs.findings, cov.findings ? 'med' : 'none'), tile('Reviewed', cov.reviewed, defs.reviewed, 'info')),
    cov.findings === 0 ? h('div', { class: 'callout' }, h('b', {}, 'Why there are no findings in this range. '), why.map((x) => h('div', {}, x))) : null,
    h('h4', {}, 'Hosts by state'), h('div', { class: 'row', style: { flexWrap: 'wrap', gap: '6px' } }, Object.entries(cov.counts).filter(([, n]) => n > 0).map(([k, n]) => h('button', { class: 'lnk', 'aria-pressed': c.state === k ? 'true' : 'false', title: d.states[k].definition, onclick: () => ui.setF({ state: c.state === k ? '' : k, hoff: '' }) }, badge(d.states[k].tone, `${d.states[k].label}: ${n}`)))),
    muted('Every host is in exactly one state. Click one to filter the host list. "Checked: nothing unusual" is a result; "Could not assess", "Analysis failed", "No telemetry" and "Stale data" mean the detector could not look, and are never counted as "nothing found".')));
}

// ------------------------------------------------------------------ hosts
function hostsView(d, c, ui) {
  const sel = h('select', { 'aria-label': 'State', onchange: (e) => ui.setF({ state: e.target.value, hoff: '' }) }, [['', 'Any state'], ...Object.entries(d.states).map(([k, v]) => [k, v.label])].map(([v, l]) => h('option', { value: v, selected: c.state === v }, l)));
  const q = h('input', { type: 'search', placeholder: 'host name', value: c.q, 'aria-label': 'Search hosts', onkeydown: (e) => e.key === 'Enter' && ui.setF({ q: e.target.value, hoff: '' }) });
  return h('div', { class: 'panel' }, h('h3', {}, 'Why each host was scanned, skipped or could not be assessed'), h('div', {}, h('div', { class: 'toolbar' }, h('label', {}, 'State', sel), h('label', {}, 'Search', q)),
    d.hosts.length ? table([
      { label: 'Host', render: (x) => ent('host', x.asset_id, x.hostname) }, { label: 'State', render: (x) => badge(d.states[x.state].tone, d.states[x.state].label, d.states[x.state].definition) }, { label: 'Why', cls: 'wide', key: 'why' },
      { label: 'History (hours with data, events)', render: (x) => h('div', {}, h('div', { class: 'small' }, D.historyText(x.history)), h('progress', { value: x.history.progress, max: 1, 'aria-label': `History ${D.progressPct(x.history)}% of the minimum`, title: x.history.enough ? 'Meets the minimum history' : `${D.progressPct(x.history)}% of the minimum history` })) },
      { label: 'Events in scan window', render: (x) => num(x.window_events) }, { label: 'Last scan', render: (x) => (x.scan ? `${ftime(String(x.scan.ts).replace('T', ' ').replace('Z', ''))} · ${num(x.scan.windows)} windows` : h('span', { class: 'dim' }, 'none in range')) }], d.hosts)
      : empty(c.state || c.q ? 'No host matches these filters.' : 'No host is in the inventory yet.', 'Hosts appear when an agent reports.'),
    d.hosts_total > d.limit ? pager(d.hosts_total, d.limit, d.offset, (o) => ui.setF({ hoff: String(o) })) : null));
}

// ------------------------------------------------------------------ scan windows
function windowsView(c) {
  const box = h('div', {}); let loaded = false;
  const det = h('details', { class: 'panel', ontoggle: () => { if (det.open && !loaded) { loaded = true; load(); } } }, h('summary', {}, 'Scan windows: every comparison the detector recorded, with its outcome'), box);
  const load = () => section(box, () => api('/ai/detect/scans' + qs({ range: c.range, outcome: c.outcome, limit: 25, offset: 0 })), (d) => h('div', {},
    muted('One row per host window. "Below threshold" is the usual outcome: the window was compared with the host\'s own history and was not unusual enough to send to the model.'),
    d.rows.length ? table([{ label: 'When', render: (x) => ftime(String(x.ts).replace('T', ' ').replace('Z', '')) }, { label: 'Host', render: (x) => ent('host', x.asset_id, x.hostname) }, { label: 'Events', render: (x) => num(x.window_events) }, { label: 'Score (0 to 1)', render: (x) => x.anomaly_score.toFixed(2) },
      { label: 'History', render: (x) => (x.cold_start ? badge('b-medium', 'building', 'History shorter than the minimum: score damped') : 'enough') }, { label: 'Outcome', render: (x) => h('span', { title: d.outcomes[x.outcome] ? d.outcomes[x.outcome].meaning : '' }, x.outcome_label) }, { label: 'Detail', render: (x) => x.error_text || '' }], d.rows) : empty('No window is recorded in this range.'),
    d.total > d.rows.length ? muted(`${d.rows.length} of ${num(d.total)} shown (the newest).`) : null), 'No windows.', 'Reading scan windows…');
  return det;
}

// ------------------------------------------------------------------ quality
function metricsView(m, c) {
  const p = D.precisionText(m); const a = D.agreementText(m.rules_comparison); const r = m.reviews;
  return h('div', { class: 'panel' }, h('h3', {}, `Detection quality (${c.range})`), h('div', {},
    h('div', { class: 'stats' },
      stat('Findings', num(m.findings.total), { sub: `${num(m.findings.pending)} still to review`, tone: 'info' }),
      stat('Reviewed', num(r.reviewed), { sub: `${r.true_positive} true positive, ${r.false_positive} false positive, ${r.needs_info} need more information; ${r.reviewers} reviewer${r.reviewers === 1 ? '' : 's'}`, tone: 'info' }),
      stat('Precision of reviewed findings', p.value, { sub: p.sub, tone: p.tone }), stat(D.AGREEMENT_LABEL, a.value, { sub: a.sub, tone: 'info' }),
      stat('AI-only findings', num(m.rule_overlap.ai_only), { sub: `${num(m.rule_overlap.corroborated_by_rules)} also had a rule alert`, tone: 'info' })),
    muted(m.precision.note), muted(m.rules_comparison.note), muted(D.REVIEW_HELP), h('ul', { class: 'muted small' }, m.caveats.map((x) => h('li', {}, x)))));
}

// ------------------------------------------------------------------ findings (review workflow)
function findingsView(box, c, f, ui) {
  const rv = h('select', { 'aria-label': 'Review status', onchange: (e) => ui.setF({ review: e.target.value, offset: '' }) }, [['pending', 'To review'], ['all', 'All'], ['true_positive', 'True positive'], ['false_positive', 'False positive'], ['needs_info', 'Needs more information']].map(([v, l]) => h('option', { value: v, selected: c.review === v }, l)));
  const bd = h('select', { 'aria-label': 'Risk band', onchange: (e) => ui.setF({ band: e.target.value, offset: '' }) }, [['', 'Any risk'], ['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']].map(([v, l]) => h('option', { value: v, selected: c.band === v }, l)));
  const list = h('div', {}); box.append(h('div', { class: 'panel' }, h('h3', {}, 'Findings to review (shadow mode)', h('span', { class: 'row' }, rv, bd)), h('div', {}, notice(D.SHADOW_NOTE), list)));
  const PAGE = 25;
  section(list, () => api('/ai/detections' + qs({ review: c.review, band: c.band, demo: f.demo, limit: PAGE, offset: c.offset })), (d) => (d.rows.length ? h('div', {}, table([
    { label: 'Risk', render: (x) => h('span', { class: 'badge ' + ui.riskClass(x.risk_band) }, `${x.risk_band} · ${x.risk_score}`) },
    { label: 'Finding (a hypothesis)', render: (x) => h('div', {}, h('div', {}, x.title, ' ', demoTag({ synthetic: Number(x.synthetic) })), h('div', { class: 'muted small' }, ent('host', x.asset_id, x.hostname || x.asset_id), ' · ', (x.category || '').replace(/_/g, ' '))) },
    { label: 'Confidence', key: 'confidence' }, { label: 'Window end', render: (x) => ftime(x.window_end) },
    { label: 'Rules', render: (x) => (Number(x.rule_alerts) ? badge('b-ok', 'also rule alert', 'A rule-based alert also fired on this host in the window') : badge('b-medium', 'AI only', 'No rule alert: only the AI stage surfaced this')) },
    { label: 'Checks', render: (x) => (Number(x.warnings) ? badge('b-medium', `${x.warnings} warning${Number(x.warnings) === 1 ? '' : 's'}`) : '') },
    { label: 'Review', render: (x) => { const [cls, l] = ui.reviewBadge(x.review || ''); return h('div', {}, badge(cls, l), x.review ? h('div', { class: 'muted small' }, `${x.reviewed_by || ''} · ${x.reviewed_ts ? ftime(x.reviewed_ts) : ''}`) : null); } }],
  d.rows, { onRow: (x) => ui.openFinding(x.finding_id, ui.refresh) }), pager(d.total, PAGE, c.offset, (o) => ui.setF({ offset: String(o) }))) : null),
  c.review === 'pending' ? 'Nothing is waiting for review in this view. See "Coverage" above for why there may be no findings at all: no unusual window, history still building, or the detector could not judge.' : 'No findings match this view.', 'Reading findings…');
}
