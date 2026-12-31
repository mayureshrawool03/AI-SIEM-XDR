'use strict';
// Incident investigation: header, analyst history and conclusion, evidence, timeline, notifications and raw events. Pure: stored rows in, plain objects out.
const M = require('../recommend/model');
const { mask } = require('../eventfmt');
const O = require('./outcome');

const J = O.J;
const epoch = (t) => !t || String(t).startsWith('1970');
const iso = (t) => (epoch(t) ? '' : M.iso(t));
const OPEN = ['new', 'investigating', 'escalated'];
const CONCLUSIONS = { suspicious: 'Suspicious', benign: 'Benign', attack_confirmed: 'Attack confirmed', false_positive: 'False positive', undetermined: 'Undetermined' };

/** status and owner from the append-only trail: the newest status-changing action, the newest assign / set_due */
function stateOf(actions) {
  let status = 'new'; let statusBy = null; let statusTs = null; let assignee = ''; let assignedBy = null; let assignedTs = null; let due = ''; let ack = null;
  for (const x of actions) {
    if (x.new_status) { status = x.new_status; statusBy = x.user; statusTs = x.ts; }
    if (x.action === 'assign') { assignee = (x.data && x.data.assignee) || ''; assignedBy = x.user; assignedTs = x.ts; }
    if (x.action === 'set_due') due = (x.data && x.data.due_ts) || '';
    if (x.action === 'acknowledge') ack = { by: x.user, ts: x.ts, note: x.note };
  }
  return { status, status_by: statusBy, status_ts: statusTs, assignee, assigned_by: assignedBy, assigned_ts: assignedTs, due_ts: due, overdue: !!due && OPEN.includes(status) && Date.parse(due) < Date.now(), acknowledged: ack };
}

/** the analyst's conclusion: the newest `conclude` action, or a dismissal as benign / false positive. It is a statement by a person and is never produced by the system or the model. */
function conclusionOf(actions) {
  let c = null;
  for (const x of actions) {
    if (x.action === 'conclude' && x.data && CONCLUSIONS[x.data.conclusion]) c = { value: x.data.conclusion, label: CONCLUSIONS[x.data.conclusion], by: x.user, role: x.role, ts: x.ts, note: x.note, action_id: x.action_id, snapshot: x.data.snapshot || null };
    else if (x.action === 'dismiss' && ['benign', 'false_positive'].includes(x.reason)) c = { value: x.reason, label: CONCLUSIONS[x.reason], by: x.user, role: x.role, ts: x.ts, note: x.note, action_id: x.action_id, snapshot: x.data && x.data.snapshot || null };
    else if (x.action === 'reopen') c = null;
  }
  return c;
}

/** the audit trail: every analyst action, in order, with who, role, when, what changed and the evidence it was made against */
function historyOf(actions) {
  const WORDS = { review: 'Started investigation', acknowledge: 'Acknowledged', escalate: 'Escalated', dismiss: 'Dismissed', resolve: 'Resolved', reopen: 'Reopened', note: 'Added a note', correct: 'Corrected the assessment', feedback: 'Gave feedback',
    assign: 'Changed the owner', set_due: 'Changed the due date', conclude: 'Recorded a conclusion', ai_requested: 'Requested an AI analysis', ai_failed: 'AI analysis request failed' };
  let prev = 'new';
  return actions.map((x) => {
    const row = { action_id: x.action_id, ts: iso(x.ts), user: x.user, role: x.role, action: x.action, label: WORDS[x.action] || x.action, note: x.note || '', reason: x.reason || '', from_status: x.new_status ? prev : '', to_status: x.new_status || '', data: x.data || {}, snapshot: (x.data && x.data.snapshot) || null };
    if (x.new_status) prev = x.new_status;
    if (x.action === 'assign') row.detail = `owner → ${(x.data && x.data.assignee) || '(none)'}`; if (x.action === 'set_due') row.detail = `due → ${(x.data && x.data.due_ts) || '(none)'}`;
    if (x.action === 'conclude') row.detail = `conclusion → ${CONCLUSIONS[x.data && x.data.conclusion] || x.data.conclusion}`;
    if (x.action === 'correct') row.detail = Object.entries(x.data || {}).filter(([k]) => k !== 'snapshot').map(([k, v]) => `${k} → ${v}`).join(', ');
    return row;
  });
}
const notes = (actions) => actions.filter((x) => x.action === 'note').map((x) => ({ action_id: x.action_id, ts: iso(x.ts), user: x.user, role: x.role, text: x.note })).reverse();

/** what the stored evidence looked like when an action was made, against what it looks like now (so a later change in evidence is visible next to an old decision) */
function snapshotOf(inc) { return { evidence_hash: inc.evidence_hash, alert_count: Number(inc.alert_count), last_ts: iso(inc.last_ts), severity: inc.severity, risk_score: Number(inc.risk_score), confidence: inc.confidence }; }

// ------------------------------------------------------------------ what happened: a sentence assembled from the records, never from a model
function whatHappened(inp) {
  const { inc, detail, network, detections, assets, outcome } = inp; const parts = [];
  const hosts = (assets || []).map((a) => a.hostname).filter(Boolean); const users = ((detail.entities || {}).users || []).slice(0, 3);
  parts.push(`${M.plural(Number(inc.alert_count), 'alert')} from ${M.plural(detections.length, 'detection rule')} were raised between ${M.utcText(iso(inc.first_ts))} and ${M.utcText(iso(inc.last_ts))}${hosts.length ? ` on ${hosts.slice(0, 3).join(', ')}${hosts.length > 3 ? ` and ${hosts.length - 3} more` : ''}` : ''}${users.length ? ` involving ${users.join(', ')}` : ''}.`);
  if (detections.length) parts.push(`The strongest detection is "${M.clip(detections[0].name, 100)}" (level ${detections[0].level}, matched ${M.plural(detections[0].matches, 'time')}).`);
  if (network.source.value) parts.push(`Traffic is recorded from ${network.source.value}${network.source.more ? ` and ${network.source.more} other address${network.source.more === 1 ? '' : 'es'}` : ''}${network.destination.value ? ` to ${network.destination.value}${network.ports.length ? ' port ' + network.ports.slice(0, 3).join(', ') : ''}` : ''}${network.direction.value ? ` (${network.direction.value}, ${network.direction.basis.startsWith('inferred') ? 'inferred' : 'recorded'})` : ''}.`);
  parts.push(`Firewall outcome: ${network.firewall.state}. ${network.firewall.text}`);
  parts.push(`These are detections and attempts. ${outcome.label}.`);
  return parts.join(' ');
}

// ------------------------------------------------------------------ evidence: every record behind the incident, found or missing
function evidenceOf(inp) {
  const { members, alerts, events, eventIdsWanted } = inp; const byAlert = new Map(alerts.map((a) => [a.alert_id, a])); const found = new Map(events.map((e) => [e.event_id, e]));
  const alertRows = members.map((m, i) => { const a = byAlert.get(m.alert_id); return { ref: 'A' + (i + 1), alert_id: m.alert_id, ts: iso(m.ts), rule_id: m.rule_id, level: Number(m.level), description: m.description, source: m.source, host: m.hostname, asset_id: m.asset_id, user: m.user, src_ip: m.src_ip, dst_ip: m.dst_ip,
    event_ids: (a ? a.event_ids : m.event_ids) || [], stored: !!a, href: M.LINK.alert(m.alert_id) }; });
  const eventRows = eventIdsWanted.map((id) => { const e = found.get(id); return { event_id: id, found: !!e, ts: e ? iso(e.ts) : '', family: e ? e.family : '', message: e ? O.clipText(e.message, 240) : '', host: e ? e.hostname : '', href: e ? M.LINK.event(id) : '', linked_by: alertRows.filter((a) => a.event_ids.includes(id)).map((a) => a.ref) }; });
  return { alerts: alertRows, events: eventRows, counts: { alerts: alertRows.length, alerts_stored: alertRows.filter((a) => a.stored).length, events_linked: eventRows.length, events_found: eventRows.filter((e) => e.found).length, events_missing: eventRows.filter((e) => !e.found).length } };
}

// ------------------------------------------------------------------ notifications: delivered only when the provider confirmed it
const NOTE_KIND = { raised: 'Incident raised', updated: 'Incident updated', test: 'Test message' };
const NOTE_STATUS = {
  sent: ['delivered', 'Delivered (confirmed by Slack)'], sending: ['in_progress', 'Attempt in progress: not confirmed'], pending: ['queued', 'Queued: not sent yet'], failed: ['failed', 'Not delivered: the last attempt failed'],
  dead: ['gave_up', 'Not delivered: gave up after repeated failures'], cancelled: ['cancelled', 'Not sent: cancelled'],
};
/** slack_outbox rows -> rows a person can trust. `confirmed` is true only for a row the provider answered with HTTP 200 and a recorded delivery time. */
function notificationsOf(rows) {
  return rows.map((r) => {
    const [state, label] = NOTE_STATUS[r.status] || ['unknown', `Unrecognised status "${r.status}": not counted as delivered`];
    const confirmed = r.status === 'sent' && Number(r.http_status) === 200 && !epoch(r.sent_ts);
    const odd = r.status === 'sent' && !confirmed;
    return { key: r.dedupe_key, channel: 'Slack', type: NOTE_KIND[r.kind] || r.kind, type_code: r.kind, severity: r.severity, status: odd ? 'unconfirmed' : state, status_label: odd ? 'Recorded as sent, but without the provider\'s confirmation: not counted as delivered' : label, confirmed,
      attempts: Number(r.attempts), created: iso(r.created_ts), delivered_at: confirmed ? iso(r.sent_ts) : '', next_attempt: ['pending', 'failed'].includes(r.status) ? iso(r.next_attempt_ts) : '', last_error: r.status === 'sent' ? '' : O.clipText(r.last_error, 200), http_status: Number(r.http_status) || null };
  }).sort((a, b) => String(b.created).localeCompare(String(a.created)));
}

// ------------------------------------------------------------------ timeline: detections, events, analyst actions, notifications and AI runs on one clock
const TL_KINDS = ['detection', 'event', 'analyst', 'notification', 'ai'];
function timelineOf(inp) {
  const out = [];
  for (const g of inp.detail.timeline || []) out.push({ kind: 'detection', ts: iso(g.first) || iso(g.last), end: g.last !== g.first ? iso(g.last) : '', title: g.description, detail: `${g.detected_by}${g.host ? ' · ' + g.host : ''}${g.src_ip ? ' · from ' + g.src_ip : ''}${g.dst_ip ? ' to ' + g.dst_ip : ''}`, count: Number(g.count), level: Number(g.level), rule_id: g.rule_id, links: (g.alert_ids || []).slice(0, 3).map((id) => ({ label: id, href: M.LINK.alert(id) })) });
  for (const e of inp.events) out.push({ kind: 'event', ts: iso(e.ts), end: '', title: O.clipText(e.message, 140) || e.family, detail: `${e.family}${e.hostname ? ' · ' + e.hostname : ''}`, count: 1, links: [{ label: e.event_id, href: M.LINK.event(e.event_id) }] });
  for (const h of inp.history) out.push({ kind: ['ai_requested', 'ai_failed'].includes(h.action) ? 'ai' : 'analyst', ts: h.ts, end: '', title: `${h.user} · ${h.label}`, detail: [h.detail, h.to_status && `status ${h.from_status} → ${h.to_status}`, h.note].filter(Boolean).join(' · '), count: 1, links: [] });
  for (const n of inp.notifications) out.push({ kind: 'notification', ts: n.delivered_at || n.created, end: '', title: `${n.channel}: ${n.type}`, detail: n.status_label, count: n.attempts, links: [] });
  for (const a of inp.analyses) out.push({ kind: 'ai', ts: iso(a.analysis_ts), end: '', title: `AI analysis ${a.status}`, detail: `${a.model || 'model not recorded'}`, count: 1, links: [] });
  return out.filter((x) => x.ts).sort((a, b) => String(a.ts).localeCompare(String(b.ts)));
}

// ------------------------------------------------------------------ raw events, safe to show
const SECRET_KEY = /(pass(word|wd)?|pwd|secret|token|api[_-]?key|authorization|credential|private[_-]?key)/i;
function redactDeep(v, depth = 0) {
  if (depth > 6) return '[nested]'; if (Array.isArray(v)) return v.slice(0, 50).map((x) => redactDeep(x, depth + 1));
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).slice(0, 80).map(([k, x]) => [k, SECRET_KEY.test(k) ? '[REDACTED]' : redactDeep(x, depth + 1)]));
  return typeof v === 'string' ? O.clipText(v, 1000) : v;
}
function rawEventView(e) {
  const data = redactDeep(J(e.data, {}));
  return { event_id: e.event_id, ts: iso(e.ts), family: e.family, hostname: e.hostname, asset_id: e.asset_id, user: O.clipText(e.user, 80), src_ip: e.src_ip, process: O.clipText(e.process, 120), rule_id: e.rule_id, severity: Number(e.severity), message: O.clipText(e.message, 1500),
    data, raw: O.clipText(e.raw, 3000), sanitised: 'Secrets (passwords, tokens, keys, credentials in URLs) are replaced with [REDACTED], control characters are removed and long values are cut. The stored record is unchanged.', href: M.LINK.event(e.event_id) };
}

module.exports = { stateOf, conclusionOf, historyOf, notes, snapshotOf, whatHappened, evidenceOf, notificationsOf, timelineOf, rawEventView, redactDeep, CONCLUSIONS, NOTE_STATUS, TL_KINDS, OPEN, iso, epoch };
