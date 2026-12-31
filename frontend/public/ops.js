// Pure logic for the operations features (no DOM): incident owner and due date, asset criticality, rule suppressions. Kept apart from app.js so it can be tested (test/ops.test.cjs) and so the
// browser and the server say the same thing: every rule here mirrors a check the API makes (backend/api/src/routes/incidents.js, assetattrs.js, routes/suppressions.js), which stays the authority.

export const CRITICALITY = [['', 'Not set'], ['low', 'Low'], ['normal', 'Normal'], ['high', 'High'], ['critical', 'Critical']];
export const CRIT_CLS = { critical: 'b-critical', high: 'b-high', normal: 'b-muted', low: 'b-low' };
export const ENVIRONMENT = [['', 'Not set'], ['production', 'Production'], ['staging', 'Staging'], ['development', 'Development'], ['test', 'Test']];
export const critLabel = (v) => (CRITICALITY.find(([k]) => k === v) || [v, v || 'Not set'])[1];
export const CRIT_NOTE = 'Criticality raises or lowers where an incident on this host sits in the queue (high x1.15, critical x1.30, low x0.90 when every affected host is low). It never changes severity, confidence or any alert.';

const TAG = /^[a-z0-9][a-z0-9:_.-]{0,31}$/;
/** "prod, pci payments" -> {tags: ['prod','pci','payments']} or {error}. Mirrors assetattrs.validate. */
export function parseTags(text) {
  const t = [...new Set(String(text || '').toLowerCase().split(/[\s,;]+/).filter(Boolean))];
  if (t.length > 10) return { error: 'at most 10 tags' };
  const bad = t.find((x) => !TAG.test(x));
  if (bad) return { error: `"${bad}" is not a valid tag: 1-32 characters, lowercase letters, digits, and : _ . -` };
  return { tags: t };
}

// ---- incident ownership
export const DUE_PRESETS = [['', 'No due date'], ['4h', 'In 4 hours'], ['1d', 'In 1 day'], ['3d', 'In 3 days'], ['7d', 'In 7 days']];
const HOURS = { '4h': 4, '1d': 24, '3d': 72, '7d': 168 };
/** A preset key -> ISO time (UTC), or '' to clear. */
export const dueFromPreset = (key, now = Date.now()) => (HOURS[key] ? new Date(now + HOURS[key] * 3600000).toISOString() : '');
const OPEN = ['new', 'investigating', 'escalated'];
/** How to show a due date: text, whether it is overdue (open incident past due) and whether it is due within 4 hours. */
export function dueState(due, status, now = Date.now()) {
  if (!due) return { text: 'No due date', overdue: false, soon: false, set: false };
  const ms = Date.parse(due); if (!Number.isFinite(ms)) return { text: 'No due date', overdue: false, soon: false, set: false };
  const open = OPEN.includes(status); const left = ms - now;
  const h = Math.round(Math.abs(left) / 3600000);
  const span = h >= 48 ? `${Math.round(h / 24)} d` : h >= 1 ? `${h} h` : `${Math.max(1, Math.round(Math.abs(left) / 60000))} min`;
  if (open && left < 0) return { text: `Overdue by ${span}`, overdue: true, soon: false, set: true };
  return { text: open ? `Due in ${span}` : 'Due date passed (incident closed)', overdue: false, soon: open && left <= 4 * 3600000, set: true };
}
export const OWNER_FILTERS = [['', 'Anyone'], ['me', 'Assigned to me'], ['none', 'Unassigned'], ['overdue', 'Overdue']];
/** The query parameters for the owner filter chosen in the toolbar. */
export const ownerParams = (v) => (v === 'overdue' ? { overdue: '1' } : v === 'me' || v === 'none' ? { assignee: v } : {});

// ---- rule suppressions
export const SCOPES = [['asset', 'This host only'], ['user', 'This account only'], ['source', 'This source address only']];
export const SUPPRESS_DAYS = [[1, '1 day'], [7, '7 days'], [14, '14 days'], [30, '30 days'], [90, '90 days']];
export const SUPPRESS_NOTE = 'Stops this rule from raising alerts for the scope you choose, until it expires. The event is still stored and tagged, so you can find what was held back. It takes effect within about a minute.';
/** Which scopes an alert can offer (a scope is only offered when the alert has that value). */
export function scopesFor(alert) {
  const a = alert || {};
  return SCOPES.filter(([k]) => (k === 'asset' && a.asset_id) || (k === 'user' && a.user) || (k === 'source' && a.src_ip));
}
/** The API body for a suppression, or {error}. Mirrors the checks in routes/suppressions.js. */
export function suppressionBody({ alert, scope, days, reason, maxDays = 90 }) {
  const a = alert || {};
  if (!a.rule_id) return { error: 'this alert has no rule id' };
  const body = { rule_id: a.rule_id, days: Number(days), reason: String(reason || '').trim(), confirm: true };
  if (scope === 'asset' && a.asset_id) body.asset_id = a.asset_id;
  else if (scope === 'user' && a.user) body.user = a.user;
  else if (scope === 'source' && a.src_ip) body.src_ip = a.src_ip;
  else return { error: 'choose what to suppress it for' };
  if (!Number.isInteger(body.days) || body.days < 1 || body.days > maxDays) return { error: `days must be a whole number from 1 to ${maxDays}` };
  if (body.reason.length < 10) return { error: 'say why this activity is expected (at least 10 characters)' };
  return { body };
}
export const SUPPRESSION_STATE = { active: ['ok', 'Active'], expired: ['muted', 'Expired'], removed: ['muted', 'Removed'] };
/** "Suppressed: wazuh-5710 on web-01 until 2026-12-24" */
export const suppressionSummary = (x) => `${x.rule_id} · ${[x.asset_id && 'host ' + x.asset_id, x.user && 'user ' + x.user, x.src_ip && 'source ' + x.src_ip].filter(Boolean).join(', ') || 'every host, user and source'}`;
