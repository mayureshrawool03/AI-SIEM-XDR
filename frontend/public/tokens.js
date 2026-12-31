// Enrollment tokens: the logic that needs no DOM (Administration > Agents & enrollment). Tested in frontend/test/tokens.test.cjs. The server checks every limit again.
export const MAX_DEVICES = 100;
export const VALIDITY = [[1, '1 hour'], [8, '8 hours'], [24, '24 hours'], [72, '3 days'], [168, '7 days']];
export const STATE_LABEL = { active: 'Active', used_up: 'Used up', expired: 'Expired', revoked: 'Cancelled' };
export const STATE_TONE = { active: 'b-ok', used_up: 'b-muted', expired: 'b-muted', revoked: 'b-critical' };

/** the form -> { body } or { error } */
export function tokenRequest(f) {
  const text = String(f.devices === undefined ? '1' : f.devices).trim();
  const n = /^\d+$/.test(text) ? Number(text) : NaN;
  if (!(n >= 1 && n <= MAX_DEVICES)) return { error: `Number of devices must be a whole number from 1 to ${MAX_DEVICES}.` };
  const hours = Number(f.hours);
  if (!VALIDITY.some(([h]) => h === hours)) return { error: 'Choose how long the token is valid.' };
  return { body: { kind: f.kind === 'collector' ? 'collector' : 'agent', label: String(f.label || '').trim(), scope: f.kind === 'collector' ? String(f.scope || '').trim() : '', max_uses: n, ttl_hours: hours } };
}
// "not found" comes from an API that does not have this address yet: say which part is old
export const listError = (e) => (e && e.status === 404 ? 'the API does not support listing tokens yet: deploy the new API image (and the new ingest image)' : (e && e.message) || 'unknown error');
export const validityText = (hours) => (VALIDITY.find(([h]) => h === Number(hours)) || [0, `${hours} hours`])[1];
/** what the person is asked to confirm before a token that registers more than one device is made; null when no review is needed */
export const reviewText = (body) => (body.max_uses > 1
  ? `This one token will let up to ${body.max_uses} devices register, for ${validityText(body.ttl_hours)}. Anyone who gets it during that time can register a device, until it is used up, expires or you cancel it. Use the smallest number and the shortest time that cover the rollout.`
  : null);
export const usedText = (t) => `${t.uses} of ${t.max_uses}`;
export const devicesText = (t) => {
  const d = t.devices || [];
  if (!d.length) return 'None yet';
  const names = d.slice(0, 4).map((x) => (x.hostname || x.agent_id) + (x.revoked ? ' (revoked)' : ''));
  return names.join(', ') + (t.uses > names.length ? ` and ${t.uses - names.length} more` : '');
};
export const cancelText = (t) => `No further device can register with this token. ${t.uses ? `The ${t.uses === 1 ? 'device' : t.uses + ' devices'} already registered with it keep${t.uses === 1 ? 's' : ''} working: revoke ${t.uses === 1 ? 'it' : 'them'} in "Enrolled agents & collectors" if needed.` : 'No device has used it yet.'}`;
