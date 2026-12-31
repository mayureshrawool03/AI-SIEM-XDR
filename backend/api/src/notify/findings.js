'use strict';
// Slack notifications for findings (README "Slack notifications for findings"): which data sources could be read, and the settings. The per-host records that are posted are built in
// hosts.js and handed over by routes/notify.js. The API never sees the Slack webhook: that exists only in the AI service.
const M = require('../recommend/model');
const owaspNotify = require('./owasp');
const aiSuggest = require('./aisuggest');

// which data source tells whether a category could be read at all (recommend/collect.js coverage keys)
const SOURCE_OF = { incident: 'incidents', authentication: 'credential', detection: 'detections', threat_intel: 'threat_intel', vulnerability: 'vulnerabilities', exposure: 'ports', configuration: 'configuration',
  integrity: 'integrity', agent_health: 'agent_health', response: 'response', behavior: 'behaviour' };
/** categories whose source was read (with or without results). A category that could not be read is not "recorded" yet, so its existing findings are never posted as new later */
function readableCategories(coverage) {
  const state = Object.fromEntries((coverage || []).map((c) => [c.key, c.state]));
  return Object.entries(SOURCE_OF).filter(([cat, key]) => state[key] && state[key] !== 'unavailable' && !(cat === 'agent_health' && state.assets === 'unavailable')).map(([cat]) => cat);
}

const THRESHOLDS = ['critical', 'high', 'medium', 'low'];
const LIMITS = { cooldown_hours: [1, 168], max_per_hour: [1, 200] };
const DEFAULTS = { enabled: false, min_severity: 'high', categories: Object.keys(M.CATEGORIES).sort(), cooldown_hours: 12, max_per_hour: 20, notify_updates: true, epoch: '', owasp: owaspNotify.DEFAULTS, ai_suggestions: aiSuggest.DEFAULTS };
/** the console's form -> { value } or { error }. Out-of-range values are refused, never adjusted. `previous` decides the epoch: it changes each time notifications are switched on */
function validateSettings(body, previous, now = Date.now()) {
  const b = body && typeof body === 'object' ? body : {};
  if (typeof b.enabled !== 'boolean' || typeof b.notify_updates !== 'boolean') return { error: 'enabled and notify_updates must be true or false' };
  if (!THRESHOLDS.includes(b.min_severity)) return { error: 'the threshold must be critical, high, medium or low' };
  if (!Array.isArray(b.categories) || b.categories.some((c) => !Object.prototype.hasOwnProperty.call(M.CATEGORIES, c))) return { error: 'categories contains an unknown category' };
  if (b.enabled && !b.categories.length) return { error: 'choose at least one category, or switch notifications off' };
  for (const [key, [lo, hi]] of Object.entries(LIMITS)) if (!Number.isInteger(b[key]) || b[key] < lo || b[key] > hi) return { error: `${key.replace(/_/g, ' ')} must be a whole number from ${lo} to ${hi}` };
  const prev = previous || DEFAULTS;
  const epoch = b.enabled ? (prev.enabled && prev.epoch ? prev.epoch : String(now)) : prev.epoch || '';
  const owasp = owaspNotify.validate(b.owasp, prev.owasp, now); if (owasp.error) return { error: owasp.error };
  const aiSug = aiSuggest.validate(b.ai_suggestions, prev.ai_suggestions); if (aiSug.error) return { error: aiSug.error };
  return { value: { owasp: owasp.value, ai_suggestions: aiSug.value, enabled: b.enabled, min_severity: b.min_severity, categories: [...new Set(b.categories)].sort(), cooldown_hours: b.cooldown_hours, max_per_hour: b.max_per_hour, notify_updates: b.notify_updates, epoch } };
}

const ANNOUNCE = { default_limit: 20, max_limit: 50 };
/** the form of "announce existing findings" -> { value } or { error }. Nothing is adjusted: an out-of-range value is refused. Mirrors finding_notify.clean_announce in the AI service. */
function validateAnnounce(body) {
  const b = body && typeof body === 'object' ? body : {};
  if (!THRESHOLDS.includes(b.min_severity)) return { error: 'the severity must be critical, high, medium or low' };
  if (!Array.isArray(b.categories) || !b.categories.length || b.categories.some((c) => !Object.prototype.hasOwnProperty.call(M.CATEGORIES, c))) return { error: 'choose at least one known category' };
  const limit = b.limit === undefined ? ANNOUNCE.default_limit : b.limit;
  if (!Number.isInteger(limit) || limit < 1 || limit > ANNOUNCE.max_limit) return { error: `the limit must be a whole number from 1 to ${ANNOUNCE.max_limit}` };
  return { value: { min_severity: b.min_severity, categories: [...new Set(b.categories)].sort(), limit, dry_run: b.dry_run === true } };
}

module.exports = { validateAnnounce, ANNOUNCE, readableCategories, validateSettings, SOURCE_OF, DEFAULTS, LIMITS, THRESHOLDS };
