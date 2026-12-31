// AI Analysis page logic that needs no DOM (docs/ai.md): what the page analyses and what it does not, the filter state -> API query, wording for every analysis state, how stale an analysis is,
// the observed-data view built from the stored evidence, links from an answer to the records behind it, and deterministic next-step pivots.
// Wording rule: the page separates what the data says (observed, deterministic) from what the model wrote (interpretation). Nothing here asserts that an attack happened or did not.

export const STATUSES = [['', 'Any status'], ['completed', 'Completed'], ['pending', 'Pending'], ['running', 'Running'], ['failed', 'Failed']];
export const BANDS = ['critical', 'high', 'medium', 'low'];
export const FLAG_OPTIONS = [['', 'Any checks'], ['warnings', 'Claim-check warnings'], ['disagrees', 'Model disagrees with the detection']];
export const PAGE_SIZES = [25, 50, 100, 200];
export const SORTS = ['created', 'level'];

// what this page is for. The numbers come from the worker's own configuration when it is reachable, never from constants that could drift.
export function scopeInfo(limits, coverage) {
  const min = (limits && limits.min_level) || (coverage && coverage.min_level) || null;
  const auto = limits ? !!limits.auto : coverage ? coverage.auto : null;
  const batch = (limits && limits.scan_batch) || (coverage && coverage.scan_batch) || null;
  return {
    analyses: ['An alert group: all alerts of one rule on one asset in a 6-hour window, anchored on the newest alert.'],
    automatic: min ? `${auto === false ? 'Automatic analysis is off. ' : ''}Groups with an alert at level ${min} or higher are analysed automatically${batch ? `, at most ${batch} per scan` : ''}; an analyst can also queue any alert group from an alert or from the list below.` : 'The automatic level threshold is not known (the AI gateway did not answer).',
    sees: ['The group’s rule, severity, time span and alert count', 'Top sources, users, processes and locations from the group’s alerts', 'A sample of up to 6 alerts and 8 events (cited as A1…, E1…)', 'Whether an authentication success from the same source followed',
      'Background about the host: listeners, file changes, vulnerabilities, configuration risks, threat-intelligence matches'],
    sanitised: 'Everything is control-character stripped, secrets are redacted, strings that look like instructions are removed and counted, and the package is size-limited and hashed. The exact package is stored and viewable.',
    notAnalysed: ['Incidents, investigations, System Logs, UEBA findings and Kubernetes findings are not analysed on this page (the AI detections tab covers a different, optional stage).', 'Free-form questions: the model has no tools, no database access and no network of its own.', 'Raw logs beyond the sampled events'],
    advisory: 'The output is advisory. It cannot change a severity, status or notification, and it cannot take any action. Response actions exist only as human-approved requests under Security Events.',
  };
}

export function jobsQuery(f) {
  const q = {};
  if (f.from && f.to) { q.from = f.from; q.to = f.to; } else q.range = f.range || '7d';
  if (['pending', 'running', 'completed', 'failed'].includes(f.status)) q.status = f.status;
  const bands = String(f.band || '').split(',').filter((b) => BANDS.includes(b)); if (bands.length) q.band = bands.join(',');
  if (f.flag === 'warnings' || f.flag === 'disagrees') q.flag = f.flag;
  const text = String(f.q || '').slice(0, 100); if (text) q.q = text;
  if (f.demo === 'hide' || f.demo === 'only') q.demo = f.demo;
  if (SORTS.includes(f.sort)) q.sort = f.sort; if (f.order === 'asc' || f.order === 'desc') q.order = f.order;
  q.limit = PAGE_SIZES.includes(Number(f.limit)) ? Number(f.limit) : 50;
  const off = parseInt(f.offset || '0', 10); q.offset = Number.isFinite(off) ? Math.min(Math.max(off, 0), 10000) : 0;
  return q;
}
export const activeFilters = (f) => ['status', 'band', 'flag', 'q'].filter((k) => !!jobsQuery(f)[k]);

// status -> [badge class, label, one-line meaning]. 'Completed' means the model produced a valid report, not that the report is right.
export const STATE = {
  completed: ['b-ok', 'Completed', 'The model produced a report that passed format validation. That is not a statement that the report is correct: read the checks and the evidence.'],
  pending: ['b-medium', 'Pending', 'Waiting in the analysis queue. The alert and detection are already complete.'],
  running: ['b-medium', 'Running', 'The local model is analysing the evidence now.'],
  failed: ['b-critical', 'Failed', 'The model did not produce a usable report. The reason is shown; the detection is unaffected.'],
  unavailable: ['b-muted', 'Unavailable', 'The local model is not reachable or the configured model is missing. The analysis waits and is retried automatically.'],
  not_configured: ['b-muted', 'Not configured', 'AI explanations are turned off or not configured. Detection, correlation and alerting work without them.'],
  none: ['b-muted', 'Not analysed yet', 'No analysis has been requested or scheduled for this alert group.'],
};
export const stateInfo = (s) => STATE[s] || ['b-muted', String(s || 'unknown'), ''];

// is the analysis still a description of the group? Alerts after it are not in it. Returns null when nothing needs saying.
export function staleness(st) {
  if (!st) return null;
  const parts = []; let tone = 'info';
  if (st.alerts_since > 0) { parts.push(`${st.alerts_since} more alert${st.alerts_since === 1 ? '' : 's'} in this group since the analysis was written${st.last_alert_ts ? ` (newest ${st.last_alert_ts})` : ''}`); tone = 'warn'; }
  if (st.current_level > st.report_level) { parts.push(`the group’s level is now ${st.current_level} (it was ${st.report_level})`); tone = 'warn'; }
  if (st.age_s !== null && st.age_s > 6 * 3600) parts.push(`the analysis is ${ageText(st.age_s)} old`);
  if (!parts.length) return null;
  return { tone, text: `This analysis describes the group as it was then: ${parts.join('; ')}. Re-analyse to include the newer data.` };
}
export function ageText(s) { if (s === null || s === undefined) return 'unknown age'; if (s < 90) return 'moments'; if (s < 5400) return Math.round(s / 60) + ' min'; if (s < 129600) return Math.round(s / 3600) + ' h'; return Math.round(s / 86400) + ' days'; }

export const COVERAGE = { analysed: 'Analysed', stale: 'Analysed, newer alerts since', queued: 'Queued or running', failed: 'Failed', none: 'Not analysed' };
export function coverageSummary(c) {
  if (!c) return 'Coverage is not available.';
  if (!c.enabled) return 'AI analysis is turned off, so no alert group is analysed.';
  if (!c.groups) return `No alert group at level ${c.min_level} or higher in the last ${c.window_h} hours, so there was nothing to analyse. That says nothing about lower-level alerts, which are never analysed automatically.`;
  const k = c.counts; const gaps = k.none + k.failed;
  return `${c.groups} alert group${c.groups === 1 ? '' : 's'} at level ${c.min_level} or higher in the last ${c.window_h} h: ${k.analysed} analysed, ${k.stale} analysed with newer alerts since, ${k.queued} waiting, ${k.failed} failed, ${k.none} not analysed.${gaps ? ' A group without an analysis has not been judged either way.' : ''}`;
}

// the model's outcome view next to the deterministic one. They are different kinds of statement: one is computed from stored facts, the other is the model's reading.
export const OUTCOME = { attempt_observed: 'Attempt observed', possible_access: 'Possible access', activity_observed: 'Activity observed', inconclusive: 'Inconclusive' };
export function outcomeCompare(model, det) {
  if (!det || !det.outcome_state) return { det: null, same: null, text: '' };
  const d = OUTCOME[det.outcome_state] || det.outcome_state; const m = OUTCOME[model] || model;
  return { det: d, same: model === det.outcome_state, text: model === det.outcome_state ? `The data-based outcome is the same: ${d}.` : `The data-based outcome is "${d}"; the model reads it as "${m}". The deterministic value is computed from stored facts; the model’s is an interpretation.` };
}

// ---- references: "A2" and "E3" in the model's text point at the sampled alerts and events in the evidence. Only a reference that exists in this report's refs becomes a link.
export function splitRefs(text, refs) {
  const out = []; const s = String(text == null ? '' : text); const rx = /\b([AE]\d{1,2})\b/g; let last = 0, m;
  while ((m = rx.exec(s))) { const r = refs && Object.prototype.hasOwnProperty.call(refs, m[1]) ? refs[m[1]] : null; if (!r || !r.id) continue; if (m.index > last) out.push({ text: s.slice(last, m.index) }); out.push({ ref: m[1], type: r.type, id: r.id }); last = m.index + m[1].length; }
  if (last < s.length) out.push({ text: s.slice(last) });
  return out.length ? out : [{ text: s }];
}

// the observed-data view: a normalised copy of what was sent to the model. A field that is absent stays absent (nothing is filled in), and every sampled record keeps its reference.
export function evidenceModel(evidence, refs) {
  const e = evidence && typeof evidence === 'object' ? evidence : {}; const inc = e.incident || {}; const obs = e.observed || {}; const asset = inc.asset || {};
  const list = (a) => (Array.isArray(a) ? a : []);
  const alerts = list(e.alerts_sample).map((x) => ({ ...x, id: refs && refs[x.ref] ? refs[x.ref].id : '' })); const events = list(e.events_sample).map((x) => ({ ...x, id: refs && refs[x.ref] ? refs[x.ref].id : '' }));
  const ctx = e.host_context || {};
  return {
    present: !!(e && inc && (inc.rule_id || inc.alert_count !== undefined)),
    scope: { rule_id: inc.rule_id || '', rule_description: inc.rule_description || '', detection_source: inc.detection_source || '', severity: inc.severity || '', max_level: inc.max_level ?? null, alert_count: inc.alert_count ?? null,
      first_seen: inc.first_seen || '', last_seen: inc.last_seen || '', duration_human: inc.duration_human || '', window_hours: inc.window_hours ?? null, mitre: list(inc.mitre_techniques), tactics: list(inc.mitre_tactics),
      asset_id: asset.asset_id || '', hostname: asset.hostname || '', os: asset.os || '', kind: asset.kind || '' },
    deterministic: e.deterministic_assessment || null,
    sources: list(obs.top_sources), users: list(obs.users), processes: list(obs.processes), locations: list(obs.locations),
    followed_by_success: e.followed_by_success || null, same_source_elsewhere: e.same_source_elsewhere || null,
    alerts, events,
    host: { listeners: list(ctx.exposed_listeners), file_changes: list(ctx.recent_file_changes), vulnerabilities: list(ctx.vulnerabilities), config_risks: list(ctx.configuration_risks), note: ctx.note || '' },
    intel: list(e.threat_intel),
  };
}
// how much of the data the model could see, said plainly
export function limitsText(model, san) {
  const out = [];
  if (model.scope.alert_count !== null && model.alerts.length < model.scope.alert_count) out.push(`The model saw ${model.alerts.length} of the group’s ${model.scope.alert_count} alerts (the newest) and ${model.events.length} event${model.events.length === 1 ? '' : 's'}; counts and top values cover the whole group.`);
  if (!model.events.length) out.push('No events were attached to the sampled alerts, so the model had no event text to read.');
  if (san && san.truncated_strings) out.push(`${san.truncated_strings} long text value${san.truncated_strings === 1 ? ' was' : 's were'} shortened before analysis.`);
  if (san && san.redactions) out.push(`${san.redactions} secret${san.redactions === 1 ? '' : 's'} redacted before analysis.`);
  if (san && san.injection_flagged) out.push(`${san.injection_flagged} string${san.injection_flagged === 1 ? '' : 's'} that looked like instructions to the model ${san.injection_flagged === 1 ? 'was' : 'were'} removed.`);
  if (model.host.note) out.push('Host background (listeners, file changes, vulnerabilities) may be unrelated to this activity.');
  return out;
}

// deterministic next steps: links into pages that already exist, built only from values in the evidence. They are not AI output and they perform no action.
export function nextSteps(model, anchorAlertId) {
  const s = model.scope; const out = [];
  if (s.asset_id) out.push({ label: 'Open the host', page: 'assets', params: { asset: s.asset_id }, why: 'Everything stored about this host.' });
  if (s.asset_id && s.rule_id) { const p = { asset: s.asset_id, rule: s.rule_id, range: '7d' }; if (s.first_seen && s.last_seen) { p.from = s.first_seen; p.to = s.last_seen; delete p.range; } out.push({ label: 'All alerts of this rule on the host', page: 'security-events', params: p, why: 'The group’s alerts, not only the sample the model saw.' }); }
  const ip = model.sources[0] && model.sources[0].src_ip; if (ip) { out.push({ label: `Events involving ${ip}`, page: 'security-events', params: { tab: 'events', q: ip, range: '7d' }, why: 'The most frequent source in the group.' }); out.push({ label: `Threat-intelligence matches for ${ip}`, page: 'threat-intel', params: { q: ip, range: '30d' }, why: 'Feed context, not proof about this activity.' }); }
  if (s.asset_id && model.host.vulnerabilities.length) out.push({ label: 'Vulnerabilities on the host', page: 'assets', params: { asset: s.asset_id, tab: 'vulns' }, why: 'Background the model was given.' });
  if (s.asset_id && model.host.file_changes.length) out.push({ label: 'File changes on the host', page: 'assets', params: { asset: s.asset_id, tab: 'files' }, why: 'Background the model was given.' });
  if (model.followed_by_success && model.followed_by_success.observed) out.push({ label: 'Authentication successes on the host', page: 'security-events', params: { asset: s.asset_id, tab: 'events', q: 'authentication_success', range: '7d' }, why: 'The data shows a success from the same source after the activity.' });
  return out;
}
