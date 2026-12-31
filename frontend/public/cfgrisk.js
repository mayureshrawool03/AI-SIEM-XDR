// Server Configuration Risk: filters and wording without DOM (tested in frontend/test/cfgrisk.test.cjs). Nothing here says "secure", "safe" or "exploitable".
export const LEVELS = [['critical', 'b-critical', 'Critical'], ['high', 'b-high', 'High'], ['medium', 'b-medium', 'Medium'], ['low', 'b-low', 'Low'], ['none', 'b-ok', 'Nothing failing'], ['unknown', 'b-muted', 'Not scored']];
const LEVEL_HELP = { none: 'No check failed in the evidence that was checked. This is not proof that the host is secure: see its coverage.', unknown: 'No source has fresh evidence for this host, so it is not scored. This is not a clean result.' };
export const levelInfo = (l) => { const x = LEVELS.find((v) => v[0] === l) || LEVELS[5]; return [x[1], x[2], LEVEL_HELP[x[0]] || ''] };
export const KIND_TONE = { misconfiguration: 'b-critical', policy_deviation: 'b-medium', vulnerability: 'b-high', telemetry: 'b-muted' };
export const kindTone = (k) => (Object.prototype.hasOwnProperty.call(KIND_TONE, k) ? KIND_TONE[k] : 'b-muted');
const COV = { fresh: ['b-ok', 'Current'], stale: ['b-high', 'Old'], none: ['b-medium', 'No data'], unavailable: ['b-critical', 'Unavailable'], unsupported: ['b-muted', 'Not supported here'] };
export const coverageInfo = (s) => (Object.prototype.hasOwnProperty.call(COV, s) ? COV[s] : COV.unavailable);
export const CONF = { high: 'All sources current', partial: 'Some sources current: the score is a lower bound', low: 'Few sources current: the score is a lower bound' };
export const confidenceText = (c) => CONF[c] || 'Unknown';

export function filtersOf(f = {}) {
  const pick = (v, ok) => (ok.includes(v) ? v : '');
  return { severity: pick(f.severity, ['critical', 'high', 'medium', 'low']), category: /^[a-z_]{3,30}$/.test(f.category || '') ? f.category : '', level: pick(f.level, ['critical', 'high', 'medium', 'low', 'none', 'unknown']),
    kind: pick(f.kind, ['misconfiguration', 'policy_deviation', 'vulnerability', 'telemetry']), status: pick(f.status, ['open', 'stale', 'not_evaluated', 'unverifiable', 'no_telemetry']),
    environment: /^[a-z]{2,20}$/.test(f.environment || '') ? f.environment : '', host: typeof f.host === 'string' ? f.host.slice(0, 200) : '', q: typeof f.q === 'string' ? f.q.slice(0, 100) : '', demo: pick(f.demo, ['hide', 'only']) };
}
export const apiQuery = (c) => new URLSearchParams(Object.entries(c).filter(([, v]) => v)).toString();
export const idOk = (v) => /^CRK-[0-9a-f]{20}$/.test(v || '');

/** the lines that explain one host's score, from the API's own numbers (no recalculation in the browser) */
export function explainScore(host, method) {
  const lines = [`Scale: ${method.scale}`, `Formula: ${method.formula}`];
  if (host.score === null) return [...lines, 'This host is not scored: no source has fresh evidence for it.'];
  lines.push(`Finding points total ${host.points_total}; criticality factor ${host.criticality_factor}${host.criticality ? ` (set to "${host.criticality}")` : ' (not set, so 1.0)'}; score ${host.score}${host.base_score !== host.score ? ` (${host.base_score} before the criticality factor)` : ''}.`);
  return lines;
}
export const contributionText = (c) => `${c.points} = ${c.parts.severity_points} (${c.parts.severity}) x ${c.parts.confidence_factor} confidence x ${c.parts.exploitability_factor} exploitability`;
