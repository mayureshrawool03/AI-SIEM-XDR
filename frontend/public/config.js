// Configuration findings: filters and wording without DOM (tested in frontend/test/config.test.cjs). No state or coverage label ever says "secure" or "compliant".
export const PLATFORMS = [['', 'All platforms'], ['server', 'Servers'], ['docker', 'Docker'], ['kubernetes', 'Kubernetes']];
const STATE = { failing: ['b-critical', 'Failing'], not_evaluated: ['b-medium', 'Not evaluated by the latest scan'], stale: ['b-high', 'State not current'], unverifiable: ['b-high', 'Cannot be verified now'], verified_fixed: ['b-ok', 'Fixed (verified by a later scan)'] };
export const stateInfo = (s) => (Object.prototype.hasOwnProperty.call(STATE, s) ? STATE[s] : ['b-high', 'State unknown']);
const COVER = { receiving: ['b-ok', 'Data received'], stale: ['b-high', 'Data is old'], no_data: ['b-medium', 'Not assessed: no data'], unavailable: ['b-critical', 'Unavailable'], not_stored: ['b-critical', 'Not assessed: results missing'] };
export const coverageInfo = (s) => (Object.prototype.hasOwnProperty.call(COVER, s) ? COVER[s] : COVER.unavailable);
/** the per-host block: what to warn about, and the heading of the list of hosts without a current assessment. A missing answer is never read as "all assessed" */
export function hostsView(s) {
  if (!s || !Array.isArray(s.rows)) return { warning: (s && s.limitation) || 'Which hosts lack a server configuration assessment was not reported by the API.', summary: '', lines: [] };
  return { warning: s.limitation || '', summary: s.rows.length ? `${s.rows.length} of ${s.total} enrolled host(s) without a current server configuration assessment` : '', lines: s.rows.map((x) => `${x.hostname} (${x.os}): ${x.why}`) };
}
export const covers = (filter, platform) => !filter || filter === platform || (filter === 'server' && (platform === 'linux' || platform === 'windows'));
export function filtersOf(f = {}) {
  return { platform: PLATFORMS.some((p) => p[0] === f.platform) ? f.platform : '', state: Object.prototype.hasOwnProperty.call(STATE, f.state || '') ? f.state : '', check: /^[A-Z0-9-]{3,30}$/.test(f.check || '') ? f.check : '',
    severity: ['critical', 'high', 'medium', 'low'].includes(f.severity) ? f.severity : '', q: typeof f.q === 'string' ? f.q.slice(0, 100) : '' };
}
export const apiQuery = (c) => new URLSearchParams(Object.entries(c).filter(([, v]) => v)).toString();
