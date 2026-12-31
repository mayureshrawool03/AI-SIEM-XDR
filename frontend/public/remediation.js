// Guided remediation page: labels and checks without DOM (tested in frontend/test/guidance.test.cjs).
export const BASIS = { verified: ['b-ok', 'Verified product data', 'Restates a stored record.'], official: ['b-low', 'Official source', 'Quoted from a documentation page that was retrieved. Check that it applies to your version.'], general: ['b-muted', 'General guidance', 'Standard practice written into the product. Not taken from your data or from the advisory.'] };
const STEP_LABEL = { confirm: 'Confirm', validate: 'Confirm', assess: 'Assess', apply: 'Apply the change', patch: 'Apply the change', prepare: 'Prepare and roll back', plan: 'Prepare and roll back', verify: 'Verify' };
export const stepLabel = (s) => (Object.prototype.hasOwnProperty.call(STEP_LABEL, s) ? STEP_LABEL[s] : 'Other');
/** a mark is something a person did, never a statement about the system */
export const markLabel = (s) => (s === 'completed' ? 'Marked completed (not verified)' : s === 'reviewed' ? 'Marked reviewed' : 'Not marked');
/** how a source may be described: only a retrieved page with the wording found is support */
export function sourceState(x) {
  const map = { supports: ['b-ok', 'Official source: wording found'], retrieved: ['b-low', 'Retrieved'], wording_missing: ['b-high', 'Retrieved, wording not found'], failed: ['b-critical', 'Could not be retrieved'], not_retrieved: ['b-muted', 'Reference only: not retrieved or checked'], not_allowed: ['b-muted', 'Reference only: site not on the allowed list'] };
  return Object.prototype.hasOwnProperty.call(map, x.state) ? map[x.state] : ['b-muted', 'Reference only'];
}
export const PATCH = { listed: 'The feed lists a fixed version.', not_listed: 'The feed lists no fixed version.', may_be_fixed: 'The inventory may already show a fixed version; the finding is still open.' };
export const STATUSES = ['open', 'in_progress', 'accepted_risk', 'resolved'];
/** why the confirm button of a status change is still disabled ('' = ready) */
export function statusProblem(status, note, reviewed, current) {
  if (!STATUSES.includes(status)) return 'Choose a status.';
  if (status === current) return 'That is already the status.';
  if ((status === 'accepted_risk' || status === 'resolved') && String(note).trim().length < 5) return status === 'accepted_risk' ? 'Record why the risk is accepted, who owns it and when it is reviewed.' : 'Say how the fix was verified (at least 5 characters).';
  return reviewed ? '' : 'Tick the box to confirm you have reviewed this change.';
}
