// Integrity Monitoring: labels and filters without DOM (tested in frontend/test/guidance.test.cjs). No state or label ever says a file or host is intact.
export const STATE_TONE = { reporting: 'b-low', incomplete: 'b-high', stale: 'b-high', agent_offline: 'b-critical', disabled: 'b-medium', not_reported: 'b-medium', unavailable: 'b-critical' };
export const stateTone = (s) => (Object.prototype.hasOwnProperty.call(STATE_TONE, s) ? STATE_TONE[s] : 'b-medium');
export const REVIEW = { approved: ['b-ok', 'approved'], unexplained: ['b-high', 'unexplained'], unknown: ['b-muted', 'not reviewed'], unavailable: ['b-medium', 'review unavailable'] };
export const reviewInfo = (r) => REVIEW[r] || REVIEW.unknown;
export const BASELINE_STATE = { drifted: ['b-high', 'differs from baseline'], deleted: ['b-medium', 'deleted'], in_baseline: ['b-low', 'matches baseline'], no_baseline: ['b-muted', 'no baseline'], not_comparable: ['b-medium', 'cannot compare content'] };
export const baselineInfo = (s) => BASELINE_STATE[s] || ['b-medium', 'unknown'];
export const PATH_STATE = { ok: 'checked', missing: 'does not exist', unreadable: 'cannot be read', partly_unreadable: 'partly unreadable' };
const ATTENTION = ['unavailable', 'agent_offline', 'stale', 'incomplete', 'disabled', 'not_reported', 'reporting'];
export const sortHosts = (hosts) => [...hosts].sort((a, b) => ATTENTION.indexOf(a.state) - ATTENTION.indexOf(b.state) || String(a.hostname).localeCompare(String(b.hostname)));
/** the sentence above the host table. It counts what is NOT being checked first, and never reports all as fine */
export function coverageSentence(hosts) {
  if (!hosts.length) return 'No monitored host is known for this selection, so nothing is being checked.';
  const n = (s) => hosts.filter((x) => x.state === s).length; const ok = n('reporting');
  return `${ok} of ${hosts.length} host(s) report recent complete scans; ${hosts.length - ok} do not or cannot be confirmed. Absence of changes is not proof of integrity.`;
}
export function reviewProblem(status, note, reviewed) {
  if (status === 'approved' && String(note).trim().length < 5) return 'Say what approved it, for example a change ticket.';
  if (status === 'unexplained' && String(note).trim().length < 5) return 'Say what was checked.';
  return reviewed ? '' : 'Tick the box to confirm you have reviewed this change.';
}
