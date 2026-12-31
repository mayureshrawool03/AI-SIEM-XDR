// UEBA page logic that needs no DOM (docs/ueba.md): wording for states and data quality, plain-language explanations of what a finding observed and what the baseline was,
// the score table, filters, links and the effect of each analyst verdict. Tested in frontend/test/ueba.test.cjs.
// Wording rule: an anomaly is a deviation from an entity's OWN history. Nothing here says "malicious", "compromised" or "normal".

export const DETECTION_STATE = {
  current: ['Running', 'ok', 'The last run finished recently and had enough data to judge at least some entities.'],
  stale: ['Not running recently', 'high', 'No successful run for a while: nothing is being judged. Absence of findings means nothing right now.'],
  insufficient_data: ['Not enough history', 'medium', 'It runs, but every entity it looked at had too little history to judge. Findings cannot appear until baselines mature.'],
  error: ['Last run failed', 'high', 'The last run ended in an error. Nothing was judged in that run.'],
  locked: ['Held by another worker', 'low', 'Another ai replica holds the lease for this detection.'],
  never_run: ['Never ran', 'medium', 'No run has been recorded: UEBA_MODE=off, migration 013 missing, or the ai service has not completed a pass yet.'],
};
export const detectionStateOf = (s) => DETECTION_STATE[s] || ['Unknown', 'medium', ''];

export const QUALITY = {
  sufficient: ['Enough history to judge', 'ok'],
  cold_start: ['Too little history (cold start)', 'medium'],
  low_volume: ['Too little activity', 'medium'],
  unpredictable: ['No predictable pattern', 'low'],
  no_telemetry: ['No telemetry to build from', 'high'],
};
export const qualityOf = (q) => QUALITY[q] || [String(q || 'unknown'), 'medium'];

export const DATA_STATE = {
  available: ['Data available', 'ok', 'This deployment produced matching events in the last 7 days.'],
  no_signal: ['No matching data', 'high', 'No matching events in the last 7 days: this detection cannot say anything here (the source is not collected, no such rule fired, or hosts are silent).'],
  weak_identity: ['Weak identity data', 'medium', 'Fewer than half of the matching events carry a user: most activity cannot be attributed to an account.'],
};
export const dataStateOf = (s) => DATA_STATE[s] || ['Unknown', 'medium', ''];

export const SEVERITY_NOTE = 'Severity is the size of the deviation plus context, from the score. It never reaches "critical": an anomaly is not a compromise.';
export const CONFIDENCE_NOTE = 'Confidence is about DATA QUALITY: how much history the baseline had. It is not the likelihood that anything harmful happened.';
export const SHADOW_NOTE = 'Shadow mode: findings are stored and shown here; nothing is added to the alert queue. UEBA_MODE=alerts lets findings that pass the policy gates also create one UEBA-labelled alert each.';

export const STATUS_LABEL = { new: 'New', investigating: 'Investigating', escalated: 'Escalated', false_positive: 'False positive', resolved: 'Resolved', expected: 'Expected activity' };
export const STATUS_TONE = { new: 'medium', investigating: 'low', escalated: 'high', false_positive: 'low', resolved: 'ok', expected: 'ok' };
export const statusLabel = (s) => STATUS_LABEL[s] || String(s || 'new');
export const SETTABLE = ['new', 'investigating', 'resolved'];

// what each verdict DOES (nothing is hidden behind a button): shown next to the buttons and recorded in the audit log
export const VERDICT = {
  expected_activity: ['This is expected', 'Creates a suppression for exactly what you declare expected (a source network, a program name, or the whole detection for this entity), for a limited time. A reason is required and is recorded with your name.'],
  false_positive: ['False positive', 'Records your verdict and counts it in the evaluation of this detection. It does NOT change any threshold or suppress anything. A reason is required.'],
  escalate: ['Escalate', 'Marks the finding escalated. With UEBA_MODE=alerts the ai service then raises one UEBA alert for it (bypassing the score gates, never the level cap); in shadow mode nothing else happens.'],
  needs_info: ['Need more information', 'Adds a note for other analysts. No status change, no suppression.'],
};
export const verdictLabel = (v) => (VERDICT[v] ? VERDICT[v][0] : v);
export function verdictEffect(verdict, finding, days) {
  const base = (VERDICT[verdict] || ['', ''])[1];
  if (verdict !== 'expected_activity' || !finding) return base;
  const o = finding.observed || {};
  const what = finding.detection === 'new_login_source' ? `logins by ${finding.user || 'this account'} from ${o.subnet || o.src_ip}` : finding.detection === 'rare_process' ? `the program ${o.process} on this host`
    : `ALL ${finding.detection.replace(/_/g, ' ')} findings for ${finding.entity_id}`;
  return `Suppresses ${what} for ${days} day(s), then it applies again. Anything else for this entity is still judged. A reason is required.`;
}
export function suppressionScope(detection, observed) {
  const o = observed || {};
  if (detection === 'new_login_source') return { key: o.subnet || o.src_ip || '*', whole: !(o.subnet || o.src_ip) };
  if (detection === 'rare_process') return { key: o.process || '*', whole: !o.process };
  return { key: '*', whole: true };
}

// ---- score table: contributions add up to the score; weights are shown as used
export function scoreTable(components, score) {
  const rows = (components || []).map((c) => ({ name: c.name, label: { deviation: 'How far from normal for this entity', rarity: 'How unlikely under its own history', volume: 'How much activity', context: 'Context in the data' }[c.name] || c.name,
    value: c.value, weight: c.weight, contribution: c.contribution, explanation: c.explanation, pct: Math.round(100 * (c.value || 0)) }));
  const total = Math.round(rows.reduce((a, r) => a + r.contribution, 0) * 10) / 10;
  return { rows, total, score, adds_up: Math.abs(total - score) <= 1.0, note: 'Score = sum of contributions (weight x value x data-quality factor). The weights are settings (UEBA_WEIGHTS), not a trained model, and the score is an ordering value, not a probability.' };
}

// ---- plain-language lines for the "what was observed" and "what is normal for this entity" sections
const fmtList = (a, n = 5) => (a || []).slice(0, n).join(', ') + ((a || []).length > n ? ', …' : '');
export function observedLines(f) {
  const o = f.observed || {};
  switch (f.detection) {
    case 'failed_login_burst': return [`${o.count} failed login(s) for ${f.user} on ${f.hostname || f.asset_id} in one ${o.bucket_minutes}-minute period starting ${o.bucket_start} UTC`, o.successful_login_followed === true ? 'A successful login by the same account followed in the window (an observed fact, not a conclusion).' : o.successful_login_followed === false ? 'No successful login by this account was seen in the window.' : ''].filter(Boolean);
    case 'privilege_activity_spike': return [`${o.count} privilege-related event(s) (sudo / su / account changes) for ${f.user} on ${f.hostname || f.asset_id} in one ${o.bucket_minutes}-minute period starting ${o.bucket_start} UTC`];
    case 'new_login_source': return [`${o.logins} successful login(s) by ${f.user} from ${o.src_ip} (${o.public === true ? 'a public address' : o.public === false ? 'a private address' : 'address type unknown'}); first at ${o.first} UTC`, o.new_subnet ? `Its network ${o.subnet} is also new to this account.` : `Its network ${o.subnet} has been used by this account before.`];
    case 'unusual_login_hour': return [`${o.logins} successful login(s) by ${f.user} at ${String(o.local_hour).padStart(2, '0')}:00 local time (UTC${o.utc_offset_min >= 0 ? '+' : '-'}${Math.floor(Math.abs(o.utc_offset_min) / 60)}:${String(Math.abs(o.utc_offset_min) % 60).padStart(2, '0')}) on ${o.local_date}${o.weekend ? ' (a weekend)' : ''}`, (o.src_ips || []).length ? `From ${fmtList(o.src_ips)}` : ''].filter(Boolean);
    case 'rare_process': return [`The program ${o.process} is running on ${f.hostname || f.asset_id} (${o.snapshots} process snapshot(s)), executable ${o.exe || 'path unknown'}${o.user ? `, user ${o.user}` : ''}`, 'The command line is not read or stored.'];
    default: return [];
  }
}
export function baselineLines(f) {
  const b = f.baseline || {};
  const head = `Built from ${b.samples} ${f.detection === 'rare_process' ? 'process snapshots' : f.detection.includes('login') && f.detection !== 'failed_login_burst' ? 'successful logins' : '15-minute periods with telemetry'} over ${b.active_days} day(s) of a ${b.window_days}-day window; computed ${b.computed_at || 'earlier'}.`;
  switch (f.detection) {
    case 'failed_login_burst': case 'privilege_activity_spike': return [head, `This account normally has about ${Number(b.expected_per_bucket).toFixed(2)} such event(s) in a period like this${b.seasonal ? ' (same weekday/weekend and hour)' : ' (overall rate: too few samples for this hour)'}; a count this high has probability about ${Number(b.tail_probability).toPrecision(2)}. Its own p99 / maximum is ${b.reference_p99_or_max}.`];
    case 'new_login_source': return [head, `Known source addresses (${b.distinct_sources}): ${(b.known_sources || []).map((s) => `${s.ip} (${s.n})`).join(', ') || 'none'}`];
    case 'unusual_login_hour': return [head, `Hours that cover 90% of its logins: ${b.hours_covering_90pct}; the share of its logins within an hour of this one is ${(100 * b.share_near_hour).toFixed(1)}%.`];
    case 'rare_process': return [head, `${b.distinct_names} distinct program names known on this host; ${b.fleet_size >= 5 ? `${b.fleet_hosts} of ${b.fleet_size} hosts run this program` : `only ${b.fleet_size} host(s) report processes, too few to say how common it is across the fleet`}.`];
    default: return [head];
  }
}

// ---- filters and links
export const FILTER_KEYS = ['entity', 'detection', 'severity', 'confidence', 'status', 'assignee'];
export const SEVERITY_OPTIONS = ['low', 'medium', 'high'];
export const CONFIDENCE_OPTIONS = ['low', 'medium', 'high'];
export const STATUS_OPTIONS = ['new', 'investigating', 'escalated', 'false_positive', 'resolved', 'expected'];
// page filter state (URL) -> API query. Only known keys with allowed values pass; the server validates again.
export function findingsQuery(f, detections = []) {
  const q = {};
  if (f.entity) q.entity = String(f.entity).trim().slice(0, 200);
  if (f.detection && detections.includes(f.detection)) q.detection = f.detection;
  if (SEVERITY_OPTIONS.includes(f.severity)) q.severity = f.severity;
  if (CONFIDENCE_OPTIONS.includes(f.confidence)) q.confidence = f.confidence;
  if (STATUS_OPTIONS.includes(f.status)) q.status = f.status;
  if (f.assignee) q.assignee = String(f.assignee).trim().slice(0, 80);
  for (const k of ['range', 'from', 'to', 'asset', 'demo']) if (f[k]) q[k] = f[k];
  if (f.sort === 'time') q.sort = 'time';
  return q;
}
export const activeFilters = (f) => FILTER_KEYS.filter((k) => f[k]);
// a Threat Hunting link for the finding's entity and window (the API suggests the search; opening it runs nothing here)
export function huntHash(h) {
  if (!h) return '';
  const p = new URLSearchParams(Object.entries({ index: h.index, q: h.q, asset: h.asset, from: h.from, to: h.to }).filter(([, v]) => v));
  return `#/discover?${p.toString()}`;
}
export const ENTITY_LABEL = (f) => (f.entity_type === 'host' ? `host ${f.hostname || f.asset_id}` : `${f.user}${f.hostname ? ' on ' + f.hostname : ''}`);
export const runAge = (min) => (min == null ? 'never' : min < 2 ? 'just now' : min < 120 ? `${min} min ago` : min < 2880 ? `${Math.round(min / 60)} h ago` : `${Math.round(min / 1440)} d ago`);
