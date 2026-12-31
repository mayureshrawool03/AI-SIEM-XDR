// AI Detections tab (docs/ai-detection.md): wording and URL state that need no DOM. Tested in frontend/test/aidetect.test.cjs.
// The page never computes a count itself: every figure comes from the API's /ai/detect/status (and /metrics), so the screen and the stored data cannot disagree. What lives here is
// how a figure is worded, so that "no finding", "not enough history", "not scanned", "data unavailable" and "analysis failed" can never be mistaken for one another.

export const RANGES = [['24h', 'Last 24 hours'], ['7d', 'Last 7 days'], ['30d', 'Last 30 days']];
export const DEFAULT_RANGE = '7d';
const STATES = ['finding', 'analysed', 'no_unusual', 'building_history', 'model_unavailable', 'analysis_failed', 'waiting', 'not_selected', 'too_few_events', 'no_recent_events', 'stale_data', 'no_telemetry'];
const pick = (v, allowed) => (allowed.includes(v) ? v : '');

/** address parameters -> the filters of this tab. Anything unknown is dropped. */
export function filtersOf(f = {}) {
  return { range: pick(f.range, RANGES.map((r) => r[0])) || DEFAULT_RANGE, state: pick(f.state, STATES), q: String(f.q || '').slice(0, 80),
    review: pick(f.review, ['pending', 'all', 'true_positive', 'false_positive', 'needs_info']) || 'pending', band: pick(f.band, ['critical', 'high', 'medium', 'low']),
    outcome: String(f.outcome || '').replace(/[^a-z_]/g, '').slice(0, 40), hoff: Math.max(0, parseInt(f.hoff || '0', 10) || 0), offset: Math.max(0, parseInt(f.offset || '0', 10) || 0) };
}

/** the four things a "0" can mean, in words. cov: the API's coverage block; det: the detector block. Returns the sentences that explain a zero finding count. */
export function zeroExplanation(cov, det) {
  if (!cov || !cov.scan_data_available) return ['The stored scan windows could not be read, so it is not known why there are no findings.'];
  const out = []; const w = cov.windows_by_outcome || []; const n = (g) => w.filter((x) => x.group === g).reduce((a, x) => a + x.n, 0); const total = cov.windows_checked;
  if (det && ['detector_off', 'ai_disabled'].includes(det.state)) out.push(`The detector is off (${det.label.toLowerCase()}), so no host has been scanned since it was turned off.`);
  if (!total) { out.push('No host window has been scanned in this time range.'); return out; }
  const below = w.filter((x) => x.outcome === 'below_threshold').reduce((a, x) => a + x.n, 0); const cold = w.reduce((a, x) => a + (x.cold || 0), 0);
  const judged = n('judged'); const failed = n('failed'); const wait = n('not_judged') - below;
  out.push(`${total} host window${total === 1 ? '' : 's'} checked: ${below} not unusual enough to send to the model${cold ? ` (${cold} of the windows belong to hosts that are still building history)` : ''}, ${judged} judged by the model, ${failed} could not be judged (model unavailable or reply rejected), ${Math.max(0, wait)} waiting or deferred.`);
  if (failed) out.push('Windows that could not be judged are not "nothing found": the model was unavailable or its reply failed validation. See the host states and the model health above.');
  if (!judged && !failed) out.push('No window was unusual enough compared with the same host\'s own history to be sent to the model. This is the expected result on a quiet or young estate.');
  return out;
}

export function historyText(h) {
  if (!h) return '';
  return `${h.hours} of ${h.hours_needed} h · ${h.events} of ${h.events_needed} events`;
}
export const progressPct = (h) => Math.round(((h && h.progress) || 0) * 100);

/** a quality figure with its sample, or a plain "not enough reviews" instead of a misleading percentage */
export function precisionText(m) {
  const r = m && m.reviews; const p = m && m.precision; if (!r || !p) return { value: 'n/a', sub: 'No quality data.', tone: 'none' };
  const n = p.tp + p.fp; const ci = p.ci95 ? ` (95% interval ${Math.round(p.ci95[0] * 100)}% to ${Math.round(p.ci95[1] * 100)}%)` : '';
  if (!r.meaningful) return { value: 'n/a', sub: `Only ${n} true-or-false verdict${n === 1 ? '' : 's'} so far (${p.tp} true, ${p.fp} false). A percentage is not shown below ${r.min_for_precision}: the interval is too wide to mean anything${ci}.`, tone: 'none' };
  return { value: `${Math.round(p.precision * 100)}%`, sub: `${p.tp} true and ${p.fp} false positive among ${n} reviewed${ci}. Reviewers: ${r.reviewers}.`, tone: p.precision < 0.5 ? 'med' : 'ok' };
}
export const AGREEMENT_LABEL = 'Agreement with rules (not recall)';
export function agreementText(rc) {
  if (!rc || rc.agreement_when_scanned === null || rc.agreement_when_scanned === undefined) return { value: 'n/a', sub: `${(rc || {}).rule_high_alerts || 0} high-severity rule alerts; none on a host the detector scanned.` };
  return { value: `${Math.round(rc.agreement_when_scanned * 100)}%`, sub: `of ${rc.flagged_by_ai_finding + rc.scanned_no_finding} high-severity rule alerts on scanned hosts, the detector also flagged ${rc.flagged_by_ai_finding}; ${rc.not_scanned} were on hosts with no scan window at that time.` };
}
export const REVIEW_HELP = 'A review is your judgement of a finding: true positive, false positive or needs more information. It is stored with your name and the time, separate from the model output and from every alert. It changes no alert, rule or status.';
export const HYPOTHESIS_NOTE = 'The explanation below was written by a language model. It is a hypothesis about unusual behaviour, not a finding of fact. Judge it against the statistics and the cited events.';
export const SHADOW_NOTE = 'Shadow mode: findings stay on this page. They are not alerts and change no severity, status, queue, dashboard, notification, rule or response action.';
export const CHECK_HELP = [
  ['Is Ollama reachable?', 'curl -s http://<ollama-host>:11434/api/tags   (Kubernetes: kubectl -n kavach exec deploy/ai -- python3 -c "import urllib.request,os;print(urllib.request.urlopen(os.environ[\'OLLAMA_URL\']+\'/api/tags\').read()[:300])")'],
  ['Is the configured model installed?', 'ollama list   (Kubernetes: kubectl -n kavach exec deploy/ollama -- ollama list). It must show the same name as OLLAMA_MODEL (qwen2.5:3b).'],
  ['What does the AI service see?', 'kubectl -n kavach logs deploy/ai --since=1h | grep -iE "detect|ollama"   and   kubectl -n kavach exec deploy/ai -- printenv OLLAMA_URL OLLAMA_MODEL AI_ENABLED AI_DETECT_MODE'],
  ['Pull a missing model', 'kubectl -n kavach exec deploy/ollama -- ollama pull qwen2.5:3b'],
];
export const ageText = (iso, now = Date.now()) => {
  const t = Date.parse(iso || ''); if (!Number.isFinite(t)) return 'never recorded';
  const s = Math.max(0, (now - t) / 1000); return s < 120 ? 'just now' : s < 7200 ? `${Math.round(s / 60)} minutes ago` : s < 172800 ? `${Math.round(s / 3600)} hours ago` : `${Math.round(s / 86400)} days ago`;
};
export const GROUP_TONE = { judged: 'b-ok', not_judged: 'b-muted', failed: 'b-critical', unknown: 'b-muted' };
export const STATE_ORDER = STATES;
