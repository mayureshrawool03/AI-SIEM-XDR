'use strict';
// OWASP findings handed to the Slack sender (docs/owasp-mapping.md, "Slack"). The API decides nothing about what is posted: services/ai/owasp_notify.py does.
//  * Every finding is sent as a small record. The sender answers with the ids it wants to post ("need_detail"); only those are expanded, from stored records, and sent again.
//  * A source that could not be read completely is not reported as read, so what it holds is not "recorded as existing" yet and cannot later be posted as new by mistake.
const collect = require('../owasp/collect');
const detail = require('../owasp/detail');
const O = require('../owasp/model');
const { clip } = require('../recommend/model');

const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const STATUSES = ['new', 'investigating', 'escalated', 'resolved'];           // a false positive is never posted
const DEFAULTS = { enabled: false, severities: ['critical', 'high'], statuses: ['new', 'escalated'], epoch: '' };
const BATCH = 500;
const DETAIL_MAX = 40;                        // messages expanded in one pass; the rest follow in the next one
const RANGE = '7d';

/** the console's OWASP form -> { value } or { error }. Not sent (an older console) keeps what is saved. The epoch changes each time it is switched on */
function validate(body, previous, now = Date.now()) {
  const prev = { ...DEFAULTS, ...(previous || {}) };
  if (body === undefined || body === null) return { value: prev };
  if (typeof body !== 'object' || typeof body.enabled !== 'boolean') return { error: 'OWASP alerts: enabled must be true or false' };
  for (const [key, allowed] of [['severities', SEVERITIES], ['statuses', STATUSES]]) {
    if (!Array.isArray(body[key]) || body[key].some((v) => !allowed.includes(v))) return { error: `OWASP alerts: ${key} may only contain ${allowed.join(', ')}` };
    if (body.enabled && !body[key].length) return { error: `OWASP alerts: choose at least one of the ${key}, or switch OWASP alerts off` };
  }
  const epoch = body.enabled ? (prev.enabled && prev.epoch ? prev.epoch : String(now)) : prev.epoch || '';
  return { value: { enabled: body.enabled, severities: SEVERITIES.filter((s) => body.severities.includes(s)), statuses: STATUSES.filter((s) => body.statuses.includes(s)), epoch } };
}

/** one finding -> the small record the sender decides on */
function light(i) {
  const category = O.categoryOf(i.category);
  return {
    id: i.finding_id, source: i.source, severity: i.severity, status: i.triage, category: O.codeOf(i.category), category_name: category.name, category_url: category.url,
    title: clip(i.title, 180), host: clip(i.hosts.map((h) => h.name).slice(0, 3).join(', ') + (i.hosts.length > 3 ? ` (+${i.hosts.length - 3} more)` : ''), 200),
    path: `#/owasp?range=30d&finding=${i.finding_id}`,
  };
}
const take = (list, n) => (list || []).slice(0, n);
/** the parts of the full detail that go into a message, bounded */
function forMessage(d) {
  return {
    relation: d.relation, confidence: d.confidence, mapping_basis: clip(d.mapping.basis, 300), stale: d.stale, status_text: clip(d.status_text, 160), severity_basis: d.severity_basis,
    first_ts: d.first_ts, last_ts: d.last_ts, rule: d.rule ? { id: clip(d.rule.id, 80), name: clip(d.rule.name, 160) } : null, why: clip(d.why, 500),
    alert_ids: take(d.alerts, 8).map((a) => a.alert_id), alerts_total: d.alerts_total || d.alerts.length,
    values: take(d.values, 8).map((v) => ({ label: clip(v.label, 80), value: clip(v.value, 220) })), evidence: take(d.evidence, 5).map((e) => ({ ts: e.ts, text: clip(e.text, 300) })),
    vulnerabilities: take(d.vulnerabilities, 5).map((v) => ({ cve: v.cve, installed: v.installed, fixed: v.fixed, severity: v.severity, advisory: v.advisory })), vulnerabilities_total: d.vulnerabilities.length,
    known: Object.fromEntries(['hosts', 'users', 'sources'].map((k) => [k, take(d.blast.known[k], 6).map((x) => clip(x.name, 80))])),
    potential: [...take(d.blast.potential.hosts, 4).map((x) => `host ${clip(x.name, 80)}: ${x.why[0] || 'reason not recorded'}`), ...take(d.blast.potential.services, 3).map((x) => `service ${clip(x.name, 100)}`)], potential_note: d.blast.potential_note,
    incidents: take(d.incidents, 4).map((x) => `${x.incident_id}: ${clip(x.title, 140)}`), events: take(d.events, 4).map((e) => e.id), events_total: d.events.length,
    investigate: take(d.investigate, 4).map((t) => clip(t, 240)), remediate: take(d.remediate, 4).map((t) => clip(t, 300)),
    references: take(d.references, 5).map((r) => ({ label: clip(r.label, 100), url: r.url })),
    missing: take([...d.unavailable.map((u) => `Unavailable: ${u} could not be read.`), ...d.missing, ...d.limits], 8).map((t) => clip(t, 220)), success: d.success,
  };
}

/** the sources that were read completely */
const readable = (data) => Object.entries(data.sourceState).filter(([, s]) => s === 'ok').map(([k]) => k);

/** post(path, body) -> { ok, body, error }. -> a summary, or { ok: false, error } */
async function handOver(post, now = Date.now()) {
  const data = await collect.compute(RANGE, '', now);
  const items = [...data.byCategory.values()].flat();
  const records = items.map(light);
  const total = {}; const wanted = [];
  const add = (body) => { for (const [k, v] of Object.entries(body)) total[k] = typeof v === 'number' ? (total[k] || 0) + v : k === 'need_detail' ? undefined : v; };
  const parts = Math.max(1, Math.ceil(records.length / BATCH));
  for (let n = 0; n < parts; n++) {
    // "this source has been read" is said only with the last batch
    const out = await post('/v1/notify/owasp', { findings: records.slice(n * BATCH, (n + 1) * BATCH), readable_sources: n === parts - 1 ? readable(data) : [] });
    if (!out.ok || out.body.ok === false) return { ok: false, error: out.ok ? out.body.error : out.error };
    wanted.push(...(out.body.need_detail || [])); add(out.body);
    if (out.body.enabled === false) break;
  }
  const now_ = wanted.slice(0, DETAIL_MAX); const expanded = []; let failed = 0;
  for (const id of now_) {
    const item = detail.findItem(data, id);
    try { expanded.push({ ...light(item), detail: forMessage(await detail.build(data, item)) }); } catch (e) { failed++; console.error('owasp notify: detail failed:', String(e.message).slice(0, 200)); }
  }
  if (expanded.length) {
    const out = await post('/v1/notify/owasp', { findings: expanded, readable_sources: [] });
    if (!out.ok || out.body.ok === false) return { ok: false, error: out.ok ? out.body.error : out.error };
    total.queued = (total.queued || 0) + (out.body.queued || 0); total.new = (total.new || 0) + (out.body.new || 0); total.updates = (total.updates || 0) + (out.body.updates || 0);
  }
  delete total.need_detail;
  return { ...total, ok: true, waiting_for_next_pass: Math.max(0, wanted.length - now_.length), detail_failed: failed, unread_sources: data.coverage.filter((c) => c.state !== 'ok').map((c) => c.label) };
}

module.exports = { validate, light, forMessage, handOver, SEVERITIES, STATUSES, DEFAULTS, DETAIL_MAX };
