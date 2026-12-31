// Slack notifications for findings: the wording and form logic. Pure (no DOM), so it is tested on its own.
export const STATUS_LABEL = { sent: 'Sent', pending: 'Waiting', sending: 'Sending', dead: 'Gave up', failed: 'Failed', cancelled: 'Not sent' };
export const STATUS_TONE = { sent: 'b-low', pending: 'b-medium', sending: 'b-medium', dead: 'b-critical', failed: 'b-critical', cancelled: 'b-muted' };
export const KIND_LABEL = { owasp: 'OWASP alert', owasp_update: 'OWASP update', cfgrisk_ai: 'AI suggestion', finding: 'New finding', finding_update: 'Update', raised: 'Incident alert', updated: 'Incident update', test: 'Test' };
const own = (map, key) => (Object.prototype.hasOwnProperty.call(map, key) ? map[key] : String(key));
export const statusLabel = (s) => own(STATUS_LABEL, s);
export const kindLabel = (k) => own(KIND_LABEL, k);
export const statusTone = (s) => (Object.prototype.hasOwnProperty.call(STATUS_TONE, s) ? STATUS_TONE[s] : 'b-muted');

export const THRESHOLD_LABEL = { critical: 'Critical only', high: 'High and critical', medium: 'Medium and above', low: 'All severities' };
/** a delivery's reference: "finding|host[|incident]" for a host alert, else the stored id */
export const refText = (ref) => { const [finding, host, incident] = String(ref || '').split('|'); return host ? `${incident || finding} · host ${host}` : finding; };
/** the form's raw values -> { settings } or { error }. A value out of range is refused, never adjusted */
export function readForm(v, limits) {
  const out = { enabled: !!v.enabled, notify_updates: !!v.notify_updates, min_severity: v.min_severity, categories: [...v.categories].sort() };
  for (const [key, label] of [['cooldown_hours', 'Cooldown'], ['max_per_hour', 'Messages per hour']]) {
    const [lo, hi] = limits[key]; const text = String(v[key]).trim(); const n = Number(text);
    if (!text || !Number.isInteger(n) || n < lo || n > hi) return { error: `${label} must be a whole number from ${lo} to ${hi}.` };
    out[key] = n;
  }
  if (out.enabled && !out.categories.length) return { error: 'Choose at least one category, or switch notifications off.' };
  if (v.owasp) {
    out.owasp = { enabled: !!v.owasp.enabled, severities: [...v.owasp.severities], statuses: [...v.owasp.statuses] };
    if (out.owasp.enabled && (!out.owasp.severities.length || !out.owasp.statuses.length)) return { error: 'For OWASP alerts, choose at least one severity and one status, or switch them off.' };
  }
  if (v.ai_suggestions) {
    if (!['critical', 'high', 'medium', 'low'].includes(v.ai_suggestions.min_severity)) return { error: 'For AI suggestion alerts, choose a severity threshold.' };
    out.ai_suggestions = { enabled: !!v.ai_suggestions.enabled, min_severity: v.ai_suggestions.min_severity };
  }
  return { settings: out };
}
/** what the administrator confirms before saving */
export function reviewLines(before, after, channel, categories) {
  const lines = [];
  if (after.enabled && !before.enabled) lines.push(`Notifications will be switched ON. Findings that already exist are recorded and not posted; only new ones are sent to ${channel}.`);
  if (!after.enabled) lines.push(before.enabled ? 'Notifications will be switched OFF. Nothing new is queued; what is already waiting is still delivered. The earlier incident alerts take over again.' : 'Notifications stay off.');
  if (after.enabled) {
    lines.push(`Threshold: ${own(THRESHOLD_LABEL, after.min_severity).toLowerCase()}, judged for each host.`);
    lines.push('Each affected host gets its own message, so one finding on many hosts makes many messages.');
    lines.push(`Categories: ${after.categories.length === Object.keys(categories).length ? 'all' : after.categories.map((c) => own(categories, c)).join(', ')}.`);
    lines.push(after.notify_updates ? `A finding is posted again for a host only if it materially changes there, at most once every ${after.cooldown_hours} hour(s) for that host.` : 'A finding is posted once for each host. Later changes are not posted.');
    lines.push(`At most ${after.max_per_hour} message(s) an hour; the rest wait in the queue.`);
  }
  if (after.owasp) lines.push(...owaspReview(before.owasp || {}, after.owasp, channel, after));
  if (after.ai_suggestions) lines.push(...aiSuggestionReview(before.ai_suggestions || {}, after.ai_suggestions, channel, after));
  return lines;
}
function aiSuggestionReview(before, now, channel, limits) {
  if (!now.enabled) return [before.enabled ? 'AI suggestion alerts will be switched OFF. What is already waiting is still delivered.' : 'AI suggestion alerts stay off.'];
  return [before.enabled ? 'AI suggestion alerts stay on.' : `AI suggestion alerts will be switched ON for ${channel}.`,
    `Open Server Configuration Risk findings of ${now.min_severity} severity or higher get an AI suggestion from the local model, generated in the background (a few at a time), and each is posted once with its evidence, its uncertainty and the official documentation the product verified. The model is local; nothing is applied automatically.`,
    `A changed evidence version posts a new message that replaces the earlier suggestion. The limit of ${limits.max_per_hour} messages an hour covers every kind, so a large backlog arrives gradually.`];
}
/** the last AI-suggestion check -> text */
export function aiSuggestionCheckText(r) {
  if (!r) return 'No AI suggestion check has run yet.';
  if (r.ok === false) return `The AI suggestion check did not finish: ${r.error || 'unknown error'}`;
  const parts = [`${r.candidates || 0} finding(s) at the threshold`, `${r.ready || 0} with a ready suggestion`, `${r.queued || 0} message(s) queued`, `${r.already_sent || 0} already sent`];
  for (const [key, text] of [['started', 'suggestion(s) started'], ['waiting', 'being generated'], ['backoff', 'waiting before a retry'], ['blocked', 'blocked (model unavailable or repeated failures)']]) if (r[key]) parts.push(`${r[key]} ${text}`);
  return parts.join(', ') + '.';
}
export const OWASP_STATUS_LABEL = { new: 'New (not yet triaged)', investigating: 'Investigating', escalated: 'Escalated', resolved: 'Resolved' };
function owaspReview(before, now, channel, limits) {
  if (!now.enabled) return [before.enabled ? 'OWASP alerts will be switched OFF. What is already waiting is still delivered.' : 'OWASP alerts stay off.'];
  const out = [before.enabled ? 'OWASP alerts stay on.' : `OWASP alerts will be switched ON for ${channel}. Findings that already exist are recorded and not posted.`,
    `OWASP severities: ${now.severities.join(', ')}. Statuses: ${now.statuses.map((s) => own(OWASP_STATUS_LABEL, s).toLowerCase()).join(', ')}.`,
    `An OWASP alert is posted again only if its severity rises or it moves to another selected status (cooldown ${limits.cooldown_hours} hour(s)). The limit of ${limits.max_per_hour} messages an hour covers both kinds.`];
  if (limits.enabled) out.push('Both kinds are on: the same problem can arrive once as a finding and once as an OWASP alert.');
  return out;
}
/** the last OWASP check -> text */
export function owaspCheckText(r) {
  if (!r) return 'No OWASP check has run since the AI service started.';
  if (r.ok === false) return `The OWASP check did not finish: ${r.error || 'unknown error'}`;
  if (r.enabled === false) return 'OWASP alerts are switched off.';
  const parts = [`${r.checked || 0} OWASP finding(s) checked`, `${r.queued || 0} message(s) queued`];
  for (const [key, text] of [['recorded_existing', 'existing recorded without posting'], ['suppressed_duplicates', 'duplicate(s) suppressed'], ['held_by_cooldown', 'waiting for the cooldown'], ['not_selected', 'outside the chosen severities or statuses'], ['waiting_for_next_pass', 'waiting for the next check'], ['detail_failed', 'could not be prepared and will be tried again']]) if (r[key]) parts.push(`${r[key]} ${text}`);
  return parts.join(', ') + '.' + (r.unread_sources && r.unread_sources.length ? ` Not fully read: ${r.unread_sources.join(', ')}.` : '');
}
/** what is wrong with delivery right now, or '' */
export function failureText(d) {
  const out = [];
  const dead = (d.counts && d.counts.dead) || 0; if (dead) out.push(`${dead} message(s) could not be delivered and are no longer being tried.`);
  const retrying = (d.deliveries || []).filter((x) => x.status === 'pending' && x.error).length; if (retrying) out.push(`${retrying} recent message(s) failed and are waiting to be tried again.`);
  const failed = (d.deliveries || []).filter((x) => x.status === 'failed').length; if (failed) out.push(`${failed} recent test message(s) failed.`);
  if (d.last_failure) out.push(`The last background check failed: ${d.last_failure.error}`);
  return out.join(' ');
}
/** one sentence on the connection -> { tone: 'ok' | 'bad', text } */
export function connectionText(connection, error) {
  if (!connection) return { tone: 'bad', text: error || 'The state of the Slack connection is not available.' };
  if (!connection.configured) return { tone: 'bad', text: `Slack is not set up: ${connection.reason || 'no webhook is configured'}.` };
  if (!connection.worker_running) return { tone: 'bad', text: 'The webhook is set, but the sender is not running in the AI service. Queued messages are not delivered until it runs.' };
  return { tone: 'ok', text: 'A webhook is configured. Use "Send test message" to confirm that it reaches the channel.' };
}
/** the last evaluation of findings -> text */
export function checkText(r) {
  if (!r) return 'No check has run since the AI service started.';
  if (r.pending) return 'The first check is still running.';
  if (r.ok === false) return `The check did not finish: ${r.error || 'unknown error'}`;
  if (r.enabled === false) return 'Notifications are switched off.';
  const parts = [`${r.checked || 0} host alert(s) checked`, `${r.queued || 0} message(s) queued`];
  if (r.no_host) parts.push(`${r.no_host} finding(s) with no identified host not sent`);
  if (r.recorded_existing) parts.push(`${r.recorded_existing} existing finding(s) recorded without posting`);
  if (r.suppressed_duplicates) parts.push(`${r.suppressed_duplicates} duplicate(s) suppressed`);
  if (r.held_by_cooldown) parts.push(`${r.held_by_cooldown} update(s) waiting for the cooldown`);
  if (r.not_selected) parts.push(`${r.not_selected} outside your threshold or categories`);
  if (r.closed) parts.push(`${r.closed} resolved or dismissed`);
  let text = parts.join(', ') + '.';
  if (r.unread_sources && r.unread_sources.length) text += ` Could not read: ${r.unread_sources.join(', ')}. Findings from these were not checked.`;
  if (r.notes && r.notes.length) text += ' ' + r.notes.join(' ');
  return text;
}
export const loadError = (e) => (e && e.status === 404 ? 'This API does not have Slack notification settings yet: deploy the new API image.' : (e && e.message) || 'could not load');

// ------------------------------------------------------------------ one-time announcement of findings that already existed
export const ANNOUNCE = { default_limit: 20, max_limit: 50 };
/** the announce form -> { value } or { error } (nothing is adjusted: the same limits as the API) */
export function readAnnounce(v, categories) {
  const sev = String(v.min_severity || ''); if (!['critical', 'high', 'medium', 'low'].includes(sev)) return { error: 'Choose a severity.' };
  const cats = (v.categories || []).filter((c) => Object.prototype.hasOwnProperty.call(categories || {}, c)); if (!cats.length) return { error: 'Choose at least one category.' };
  const limit = Number(v.limit); if (!Number.isInteger(limit) || limit < 1 || limit > ANNOUNCE.max_limit) return { error: `The limit must be a whole number from 1 to ${ANNOUNCE.max_limit}.` };
  return { value: { min_severity: sev, categories: [...new Set(cats)].sort(), limit } };
}
/** the answer of a preview or of the real announcement -> text for the page */
export function announceText(r, preview) {
  if (!r) return '';
  if (r.ok === false) return `Not done: ${r.error || 'unknown error'}`;
  const held = r.announce_held || 0;
  if (preview) return `${r.would_announce || 0} message(s) would be posted${held ? `, ${held} more would be held back by the limit (announce again afterwards to continue)` : ''}. Nothing was posted or recorded.`;
  return `${r.queued || 0} message(s) queued${held ? `, ${held} more held back by the limit: announce again to continue` : ''}. Each finding is announced once; repeating this cannot post the same one again.`;
}
