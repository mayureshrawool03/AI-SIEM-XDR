'use strict';
// Response actions: request -> (approval for high-impact) -> manual execution recorded as completed. The platform never
// executes an action itself; it records who asked, why, who authorised it and the outcome, all audit-logged.
const crypto = require('crypto');
const net = require('net');
const ch = require('../ch');
const audit = require('../audit');
const respcmd = require('../respcmd');

const CATALOG = {
  collect_forensics: { label: 'Collect forensic triage', impact: 'low', target: 'asset', help: 'Capture volatile data and logs from the host with your EDR/forensics tooling.' },
  block_ip: { label: 'Block IP at the perimeter', impact: 'high', target: 'ip', help: 'Add a deny rule for this address in your firewall / WAF / security group. Check it is not a shared NAT or partner address first.' },
  disable_account: { label: 'Disable user account', impact: 'high', target: 'user', help: 'Disable the account in your identity provider or on the host and revoke active sessions. Confirm with the account owner or their manager.' },
  isolate_host: { label: 'Isolate host from network', impact: 'high', target: 'asset', help: 'Quarantine the host with your EDR or network controls. This interrupts every service on it. Confirm the owner and business impact first.' },
  collect_triage: { label: 'Collect host triage (read-only, via the host responder)', impact: 'high', target: 'asset', help: 'Ask the host\'s responder to collect volatile data (processes, connections, logins, scheduled jobs, account names, key fingerprints, /tmp listing) and send it back. Nothing on the host is changed. Needs a responder installed on that host; impact is high on purpose: it needs a second person\'s approval, and a third (dispatch_response) to send it.' },
  kill_process: { label: 'Terminate process', impact: 'high', target: 'process', help: 'Stop the process on the host and preserve its binary and memory first if you need evidence.' },
};
const OPEN = ['requested', 'approved'];            // 'dispatched' (a command is with the host's responder) is deliberately not here: it cannot be cancelled or completed by hand
const INC_ID = /^[A-Za-z0-9_-]{1,40}$/;
const linkMsg = 'linking a response action to an incident needs migration 019 (db/clickhouse/migrations/019_incident_response_link.sql)';
const noIncCol = (e) => /incident_id/i.test(String((e && e.message) || e));
const isPrivate = (ip) => /^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.|22[4-9]\.|23\d\.|255\.)/.test(ip) || ip === '::1' || ip === '::' || /^f[cd]/i.test(ip) || /^fe80/i.test(ip);

const put = (r) => ch.insert('response_actions', [{ ...r, updated_ts: ch.ts(new Date()) }]);

/** records a request for a response action (nothing is executed). Used by POST /response/actions and by a recommendation (routes/recommendations.js), so both apply the same checks and audit entry */
async function requestAction(req, input) {
  const b = input || {}; const def = typeof b.action === 'string' && Object.prototype.hasOwnProperty.call(CATALOG, b.action) ? CATALOG[b.action] : null;
  if (!def) return { __status: 400, error: 'unknown action' };
  const target = String(b.target || '').trim().slice(0, 300); const reason = String(b.reason || '').trim().slice(0, 1000);
  if (!target) return { __status: 400, error: 'target required' };
  if (reason.length < 10) return { __status: 400, error: 'a reason of at least 10 characters is required' };
  if (def.target === 'ip') {
    if (!net.isIP(target)) return { __status: 400, error: 'target must be an IP address' };
    if (isPrivate(target)) return { __status: 400, error: 'refusing to block a loopback, private, link-local, multicast or unspecified address' };
  }
  let asset = null;
  if (def.target === 'asset' || b.asset_id) {
    const id = def.target === 'asset' ? target : String(b.asset_id);
    asset = (await ch.query('SELECT asset_id, anyLast(hostname) AS hostname, anyLast(kind) AS kind FROM siem.assets WHERE asset_id = {id:String} GROUP BY asset_id', { id }))[0];
    if (!asset) return { __status: 404, error: 'asset not found' };
    if (b.action === 'isolate_host' && asset.kind !== 'host') return { __status: 400, error: 'only host assets can be isolated' };
  }
  if (b.confirm !== target) return { __status: 400, error: 'confirmation does not match the target' };
  // an action requested from an incident is linked to it; the incident must exist and still be a live record (not merged away)
  let incidentId = '';
  if (b.incident_id) {
    incidentId = String(b.incident_id);
    if (!INC_ID.test(incidentId)) return { __status: 400, error: 'incident_id is not valid' };
    let inc;
    try { inc = (await ch.query("SELECT incident_id, merged_into FROM siem.incidents FINAL WHERE incident_id = {id:String}", { id: incidentId }))[0]; }
    catch (e) { if (/UNKNOWN_TABLE|doesn't exist|does not exist/i.test(String(e.message))) return { __status: 503, error: 'incidents are not set up yet (migration 009)' }; throw e; }
    if (!inc) return { __status: 404, error: 'incident not found' };
    if (inc.merged_into) return { __status: 409, error: 'this incident was merged into ' + inc.merged_into + '; request the action from that incident' };
  }
  const dup = await ch.query("SELECT count() AS n FROM siem.response_actions FINAL WHERE action = {a:String} AND target = {t:String} AND status IN ('requested', 'approved', 'dispatched')", { a: b.action, t: target });
  if (Number(dup[0].n)) return { __status: 409, error: 'an open request for this action and target already exists' };
  const now = ch.ts(new Date()); const id = 'RA-' + crypto.randomBytes(5).toString('hex').toUpperCase();
  const row = { action_id: id, created_ts: now, alert_id: String(b.alert_id || '').slice(0, 80), investigation_id: String(b.investigation_id || '').slice(0, 80), asset_id: asset ? asset.asset_id : '', hostname: asset ? asset.hostname : '',
    action: b.action, target, impact: def.impact, status: def.impact === 'low' ? 'approved' : 'requested', requested_by: req.user.name, reason, decided_by: def.impact === 'low' ? 'auto (low impact)' : '', decision_note: '', completed_by: '', outcome_note: '', synthetic: 0 };
  if (incidentId) row.incident_id = incidentId;       // only when linked: before migration 019 a request without an incident keeps working unchanged
  try { await put(row); } catch (e) { if (incidentId && noIncCol(e)) return { __status: 503, error: linkMsg }; throw e; }
  audit.log(req, 'response.request', id, `${b.action} ${target} (${def.impact}): ${reason}${incidentId ? ' [incident ' + incidentId + ']' : ''}`);
  return { ok: true, action_id: id, status: row.status };
}

module.exports = (app, h) => {
  const deps = respcmd.realDeps();
  const svc = respcmd.create(deps, put);
  respcmd.startReconciler(svc, deps);
  const get = async (id) => (await ch.query('SELECT * FROM siem.response_actions FINAL WHERE action_id = {id:String}', { id }))[0];

  app.get('/response/catalog', ...h('read', async () => ({ catalog: CATALOG })));
  app.get('/response/actions', ...h('read', async (req) => {
    const q = req.query; const conds = ['1']; const params = {};
    if (q.status) { params.st = String(q.status).slice(0, 20); conds.push('status = {st:String}'); }
    if (q.open === '1') conds.push("status IN ('requested', 'approved')");
    if (q.alert_id) { params.al = String(q.alert_id).slice(0, 80); conds.push('alert_id = {al:String}'); }
    if (q.incident_id) { if (!INC_ID.test(String(q.incident_id))) return { __status: 400, error: 'incident_id is not valid' }; params.inc = String(q.incident_id); conds.push('incident_id = {inc:String}'); }
    if (q.asset) { params.as = String(q.asset).slice(0, 200); conds.push('asset_id = {as:String}'); }
    let rows;
    try { rows = await ch.query(`SELECT * FROM siem.response_actions FINAL WHERE ${conds.join(' AND ')} ORDER BY updated_ts DESC LIMIT 200`, params); }
    catch (e) { if (q.incident_id && noIncCol(e)) return { __status: 503, error: linkMsg }; throw e; }
    const c = await ch.query("SELECT countIf(status = 'requested') AS pending, countIf(status = 'approved') AS awaiting_execution FROM siem.response_actions FINAL");
    return { rows: await svc.refresh(rows), pending: Number(c[0].pending), awaiting_execution: Number(c[0].awaiting_execution) };
  }, { csv: { name: 'response-actions', paged: false, columns: ['action_id', 'created_ts', 'updated_ts', 'action', 'target', 'impact', 'status', 'requested_by', 'decided_by', 'completed_by', 'alert_id', 'incident_id', 'investigation_id', 'hostname', 'reason', 'decision_note', 'outcome_note'] } }));

  app.post('/response/actions', ...h('respond', async (req) => requestAction(req, req.body)));

  app.post('/response/actions/:id/decide', ...h('approve_response', async (req) => {
    const r = await get(req.params.id); if (!r) return { __status: 404, error: 'not found' };
    const b = req.body || {}; if (!['approve', 'reject'].includes(b.decision)) return { __status: 400, error: 'decision must be approve or reject' };
    if (r.status !== 'requested') return { __status: 409, error: 'only requested actions can be decided' };
    if (r.requested_by === req.user.name) return { __status: 403, error: 'the requester cannot approve their own action (four-eyes rule)' };
    if (b.decision === 'reject' && !String(b.note || '').trim()) return { __status: 400, error: 'a note is required when rejecting' };
    await put({ ...r, status: b.decision === 'approve' ? 'approved' : 'rejected', decided_by: req.user.name, decision_note: String(b.note || '').slice(0, 500) });
    audit.log(req, 'response.' + b.decision, r.action_id, `${r.action} ${r.target}: ${b.note || ''}`); return { ok: true };
  }));
  app.post('/response/actions/:id/complete', ...h('respond', async (req) => {
    const r = await get(req.params.id); if (!r) return { __status: 404, error: 'not found' };
    if (r.status !== 'approved') return { __status: 409, error: 'only approved actions can be completed' };
    const note = String((req.body || {}).outcome || '').trim(); if (note.length < 5) return { __status: 400, error: 'describe what was done (outcome note required)' };
    await put({ ...r, status: 'completed', completed_by: req.user.name, outcome_note: note.slice(0, 1000) });
    audit.log(req, 'response.complete', r.action_id, `${r.action} ${r.target}: ${note}`); return { ok: true };
  }));
  app.post('/response/actions/:id/cancel', ...h('respond', async (req) => {
    const r = await get(req.params.id); if (!r) return { __status: 404, error: 'not found' };
    if (!OPEN.includes(r.status)) return { __status: 409, error: 'action is already closed' };
    if (r.requested_by !== req.user.name && !require('../auth').can(req.user.role, 'admin')) return { __status: 403, error: 'only the requester or an admin can cancel' };
    await put({ ...r, status: 'cancelled', decided_by: req.user.name, decision_note: String((req.body || {}).note || '').slice(0, 500) });
    audit.log(req, 'response.cancel', r.action_id, `${r.action} ${r.target}`); return { ok: true };
  }));

  // Sending an approved host-triage command to the host's responder (docs/response-channel-design.md). Separate permission; the signer re-checks the approval itself.
  app.post('/response/actions/:id/dispatch', ...h('dispatch_response', async (req) => svc.dispatch(req, req.params.id, req.body)));
  app.get('/response/actions/:id/command', ...h('read', async (req) => svc.command(req, req.params.id)));
  app.get('/response/actions/:id/results', ...h('investigate', async (req) => svc.results(req, req.params.id)));
  app.get('/response/channel', ...h('read', async () => svc.channel()));
  app.get('/response/responders', ...h('admin', async () => svc.responders()));
  app.post('/response/responders/token', ...h('dispatch_response', async (req) => svc.enrollToken(req, req.body)));

  // Operational status for the top bar: data freshness and queues needing attention.
  app.get('/meta/status', ...h('read', async () => {
    const [lag, q, ra] = await Promise.all([
      ch.query("SELECT dateDiff('second', max(ingest_ts), now64(3)) AS lag_s FROM siem.events"),
      ch.query(`SELECT countIf(st = 'new') AS new_alerts, countIf(st = 'new' AND level >= 13) AS new_critical FROM (SELECT a.level AS level, coalesce(nullIf(s.status, ''), 'new') AS st FROM siem.alerts AS a
        LEFT JOIN (SELECT alert_id, argMax(status, updated_ts) AS status FROM siem.alert_status GROUP BY alert_id) AS s ON a.alert_id = s.alert_id WHERE a.ts > now() - INTERVAL 24 HOUR AND a.level >= 10)`),
      ch.query("SELECT countIf(status = 'requested') AS pending, countIf(status = 'approved') AS awaiting FROM siem.response_actions FINAL")]);
    return { lag_s: Number(lag[0].lag_s), new_high_alerts_24h: Number(q[0].new_alerts), new_critical_24h: Number(q[0].new_critical), pending_approvals: Number(ra[0].pending), awaiting_execution: Number(ra[0].awaiting) };
  }));
};
module.exports.CATALOG = CATALOG;
module.exports.requestAction = requestAction;
