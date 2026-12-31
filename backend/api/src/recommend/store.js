'use strict';
// Recommendations: what people did with them. siem.recommendation_actions (migration 024) is append-only: status changes, saved AI analyses and response requests. Nothing is updated or deleted.
// The recommendations themselves are computed from stored data each time; only this history is kept. Without the table, recommendations still show; status changes say what is missing.
const crypto = require('crypto');
const ch = require('../ch');
const M = require('./model');

const MSG = 'status and history are not set up yet: apply migration 024 (db/clickhouse/migrations/024_recommendation_actions.sql) and its grant (db/clickhouse/grants/recommendations.grant.sql)';
const parse = (s) => { try { return s ? JSON.parse(s) : {}; } catch { return {}; } };
const missing = (e) => /UNKNOWN_TABLE|Code: 60\b|doesn't exist|does not exist/i.test(String((e && e.message) || e));
const denied = (e) => /ACCESS_DENIED|Code: 497\b|Not enough privileges/i.test(String((e && e.message) || e));

/** -> { available, reason, statuses: Map(rec_id -> {status, ts, user, note, snapshot}), analysed: Set(rec_id) } */
async function statuses() {
  try {
    const rows = await ch.query("SELECT rec_id, argMax(new_status, ts) AS status, toString(max(ts)) AS at, argMax(user, ts) AS by_user, argMax(note, ts) AS note, argMax(data, ts) AS data FROM siem.recommendation_actions WHERE new_status != '' AND startsWith(rec_id, 'REC-') GROUP BY rec_id LIMIT 5000");
    const analysed = new Set((await ch.query("SELECT DISTINCT rec_id FROM siem.recommendation_actions WHERE action = 'ai_analysis' AND startsWith(rec_id, 'REC-') LIMIT 5000")).map((r) => r.rec_id));
    return { available: true, reason: '', analysed, statuses: new Map(rows.map((r) => [r.rec_id, { status: r.status, ts: M.iso(r.at), user: r.by_user, note: r.note, snapshot: parse(r.data) }])) };
  } catch (e) {
    console.error('recommendation status read failed:', String(e.message).slice(0, 200));
    return { available: false, reason: missing(e) ? MSG : denied(e) ? "the API's database account may not read the recommendation history (apply db/clickhouse/grants/recommendations.grant.sql)" : 'the recommendation history could not be read', analysed: new Set(), statuses: new Map() };
  }
}
async function history(id) {
  const rows = await ch.query('SELECT event_id, toString(ts) AS at, user, role, action, new_status, note, data FROM siem.recommendation_actions WHERE rec_id = {id:String} ORDER BY ts DESC LIMIT 100', { id });
  return rows.map((r) => ({ event_id: r.event_id, ts: M.iso(r.at), user: r.user, role: r.role, action: r.action, status: r.new_status, note: r.note, data: parse(r.data) }));
}
async function add(req, recId, action, { status = '', note = '', data = {} } = {}) {
  const row = { event_id: crypto.randomUUID(), rec_id: recId, ts: ch.ts(new Date()), user: req.user.name, role: req.user.role, action, new_status: status, note: String(note).slice(0, 1000), data: JSON.stringify(data) };
  try { await ch.insert('recommendation_actions', [row]); }
  catch (e) { const err = new Error(missing(e) ? MSG : denied(e) ? "the API's database account may not write the recommendation history (apply db/clickhouse/grants/recommendations.grant.sql)" : 'the change could not be saved'); err.unavailable = true; err.cause = e; throw err; }
  return row;
}

/** what a status change remembers, so that later changes in the evidence can be pointed out */
const snapshotOf = (rec) => ({ title: rec.title, category: rec.category, severity: rec.severity, last_ts: rec.last_ts, time_basis: rec.time_basis, hosts: rec.blast.known.hosts.map((h) => h.id), users: rec.blast.known.users.map((u) => u.id), evidence_total: rec.evidence_total });
/** has the evidence grown since the status was set? -> [reasons] (empty = no) */
function newSince(rec, st) {
  if (!st || !['resolved', 'dismissed'].includes(st.status)) return [];
  const s = st.snapshot || {}; const out = [];
  const hosts = rec.blast.known.hosts.filter((h) => !(s.hosts || []).includes(h.id)); if (hosts.length) out.push(`${M.plural(hosts.length, 'host')} not affected before: ${hosts.slice(0, 3).map((h) => h.name).join(', ')}`);
  const users = rec.blast.known.users.filter((u) => !(s.users || []).includes(u.id)); if (users.length) out.push(`new accounts in the evidence: ${users.slice(0, 3).map((u) => u.name).join(', ')}`);
  if (s.severity && M.rankSev(rec.severity) < M.rankSev(s.severity)) out.push(`severity rose from ${s.severity} to ${rec.severity}`);
  if (rec.time_basis === 'range' && s.last_ts && rec.last_ts > s.last_ts) out.push('newer evidence has arrived');
  return out;
}

const reasonOf = (e) => (missing(e) ? MSG : denied(e) ? "the API's database account may not read the recommendation history (apply db/clickhouse/grants/recommendations.grant.sql)" : 'the recommendation history could not be read');
module.exports = { statuses, history, add, snapshotOf, newSince, reasonOf, MSG };
