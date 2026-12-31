'use strict';
// Incident investigation (docs/incident-investigation.md): one incident as nine full-page sections.
//   GET  /incident/:id/:tab      tab = overview | evidence | timeline | network | blast | detections | assets | ai | actions | events     (?kind=… on timeline, ?offset= on events and evidence)
//   POST /incident/:id/ai/analyze    (ai) ask the configured local model to analyse THIS incident now; recorded in the audit trail; the page polls GET /incident/:id/ai
// Everything except the AI section is computed from stored records WITHOUT a model. The only writes are the analyst's actions (made through POST /incidents/:id/actions, which owns the
// audit trail) and the record that an analyst asked for an AI analysis. Nothing here blocks traffic, isolates a host, notifies anyone or runs a command.
const crypto = require('crypto');
const ch = require('../ch');
const auth = require('../auth');
const audit = require('../audit');
const attrs = require('../assetattrs');
const assignees = require('../assignees');
const M = require('../recommend/model');
const O = require('../incident/outcome');
const R = require('../incident/risk');
const Mo = require('../incident/model');
const AI = require('../incident/ai');
const Blast = require('../incident/blast');
const rec = require('./recommendations');

const GW = () => (process.env.AI_GATEWAY_URL || 'http://ai:8090').replace(/\/$/, '');
const TOKEN = () => process.env.AI_SERVICE_TOKEN || '';
const aiOn = () => String(process.env.AI_ENABLED ?? 'true').toLowerCase() !== 'false';
const ID = /^[A-Za-z0-9._-]{1,40}$/;
const TABS = ['overview', 'evidence', 'timeline', 'network', 'blast', 'detections', 'assets', 'ai', 'actions', 'events'];
const J = O.J;
const missing = (e) => /UNKNOWN_TABLE|Code: 60\b|doesn't exist|does not exist/i.test(String((e && e.message) || e));
const isAdmin = (req) => !!(req.user && auth.can(req.user.role, 'admin'));
const LABEL = 'Everything on this page except the "AI assessment" section is computed from stored records by fixed rules, without a model. The AI assessment is a separate, labelled hypothesis that changes nothing: no severity, risk, status or notification, and no action on any system.';

/** reads everything about one incident once. Optional sources degrade separately (a note, never a blank): only the incident itself must exist. */
async function bundle(id) {
  const notes = []; const soft = async (label, fn, table) => { try { return await fn(); } catch (e) { console.error(`investigation: ${label}:`, String(e.message).slice(0, 200)); notes.push(missing(e) && table ? `${label}: the table siem.${table} does not exist yet (apply its migration).` : `${label} could not be read.`); return null; } };
  const inc = (await ch.query('SELECT * FROM siem.incidents AS i FINAL WHERE i.incident_id = {id:String}', { id }))[0];
  if (!inc) return { missing: true };
  const [actionsRaw, members, analyses] = await Promise.all([
    soft('The analyst history', () => ch.query('SELECT action_id, toString(ts) AS at, user, role, action, new_status, reason, note, data FROM siem.incident_actions WHERE incident_id = {id:String} ORDER BY ts', { id }), 'incident_actions'),
    ch.query('SELECT alert_id, toString(ts) AS at, rule_id, level, source, categories, asset_id, hostname, user, src_ip, dst_ip, process, description, mitre_ids, mitre_tactics, event_ids FROM siem.incident_members FINAL WHERE incident_id = {id:String} ORDER BY ts LIMIT 200', { id }),
    soft('The AI analyses', () => ch.query('SELECT analysis_id, toString(analysis_ts) AS at, status, model, prompt_version, schema_version, evidence_hash, evidence_refs, result, validation, duration_ms, error FROM siem.incident_analyses WHERE incident_id = {id:String} ORDER BY analysis_ts DESC LIMIT 10', { id }), 'incident_analyses'),
  ]);
  const actions = (actionsRaw || []).map((x) => ({ ...x, ts: x.at, data: J(x.data, {}) })); for (const m of members) m.ts = m.at; for (const a of analyses || []) a.analysis_ts = a.at;
  const ids = members.map((m) => m.alert_id);
  const alerts = ids.length ? await soft('The linked alerts', () => ch.query('SELECT alert_id, toString(ts) AS at, level, rule_id, `groups` AS groups, context, event_ids, src_ip, dst_ip, asset_id, hostname, user, source, description FROM siem.alerts WHERE alert_id IN {ids:Array(String)} LIMIT 400', { ids })) : [];
  for (const a of alerts || []) a.ts = a.at;
  const eventIds = [...new Set([...members.flatMap((m) => m.event_ids || []), ...(alerts || []).flatMap((a) => a.event_ids || [])])].slice(0, 200);
  const from = new Date(Date.parse(M.iso(inc.first_ts)) - 6 * 3600000); const to = new Date(Date.parse(M.iso(inc.last_ts)) + 6 * 3600000);
  const [events, notifications, hostRows] = await Promise.all([
    eventIds.length ? soft('The linked events', () => ch.query('SELECT event_id, toString(ts) AS at, family, asset_id, hostname, user, src_ip, dst_ip, process, rule_id, severity, message, data, raw FROM siem.events WHERE event_id IN {ids:Array(String)} AND ts BETWEEN {a:DateTime64(3)} AND {b:DateTime64(3)} ORDER BY ts LIMIT 200', { ids: eventIds, a: ch.ts(from), b: ch.ts(to) })) : [],
    soft('The notification records', () => ch.query('SELECT dedupe_key, kind, severity, status, attempts, toString(next_attempt_ts) AS next_at, last_error, http_status, toString(created_ts) AS created_at, toString(sent_ts) AS sent_at FROM siem.slack_outbox FINAL WHERE incident_id = {id:String} ORDER BY created_ts DESC LIMIT 50', { id }).then((rows) => rows.map((r) => ({ ...r, next_attempt_ts: r.next_at ?? r.next_attempt_ts, created_ts: r.created_at ?? r.created_ts, sent_ts: r.sent_at ?? r.sent_ts }))), 'slack_outbox'),
    soft('The affected hosts', () => { const hs = [...new Set(members.map((m) => m.asset_id).filter(Boolean))].slice(0, 30); return hs.length ? ch.query('SELECT asset_id, anyLast(hostname) AS hostname, anyLast(os_name) AS os_name, anyLast(os_version) AS os_version, anyLast(ips) AS ips, anyLast(agent_version) AS agent_version, toString(max(last_seen)) AS seen_at, toString(max(last_inventory)) AS inventory_at FROM siem.assets WHERE asset_id IN {h:Array(String)} GROUP BY asset_id', { h: hs }) : []; }),
  ]);
  for (const e of events || []) e.ts = e.at;
  const ips = [...new Set([...members.flatMap((m) => [m.src_ip, m.dst_ip])].filter((x) => x && O.isIp(x)))].slice(0, 60);
  const owners = ips.length ? await soft('The address owners', () => ch.query('SELECT asset_id, anyLast(hostname) AS hostname, anyLast(ips) AS host_ips FROM siem.assets GROUP BY asset_id HAVING hasAny(host_ips, {ips:Array(String)}) LIMIT 100', { ips })) : [];
  const ipOwner = new Map(); for (const o of owners || []) for (const ip of o.host_ips || []) if (ips.includes(ip)) ipOwner.set(ip, { asset_id: o.asset_id, hostname: o.hostname });
  let attr = new Map(); try { attr = (await attrs.all()).map; } catch { notes.push('Host criticality and environment could not be read.'); }
  const detail = J(inc.detail, {}); const state = Mo.stateOf(actions);
  const assets = (hostRows || []).map((a) => { const at = attr.get(a.asset_id) || {}; return { asset_id: a.asset_id, hostname: a.hostname || a.asset_id, os: [a.os_name, a.os_version].filter(Boolean).join(' '), ips: (a.ips || []).slice(0, 6), last_seen: M.iso(a.seen_at), inventory_at: M.iso(a.inventory_at), agent_version: a.agent_version, criticality: at.criticality || '', environment: at.environment || '', owner: at.owner || '' }; });
  const network = O.networkOf({ alerts: alerts || [], events: events || [], members, ipOwner });
  const detections = O.detectionRows(members, alerts || [], detail.timeline);
  return { inc, detail, state, actions, members, alerts: alerts || [], events: events || [], eventIds, analyses: analyses || [], notifications: notifications || [], assets, network, detections, ipOwner, notes, alertsOk: alerts !== null, eventsOk: events !== null };
}

const corrections = (actions) => { const c = {}; for (const x of actions) if (x.action === 'correct') for (const k of ['title', 'severity', 'confidence', 'stage']) if (x.data && x.data[k] !== undefined && k !== 'snapshot') c[k] = { value: x.data[k], by: x.user, ts: M.iso(x.ts), reason: x.note }; return c; };
const nextStepOf = (b, conclusion) => {
  const g = (b.detail.guidance || {}).investigate || []; const st = b.state.status;
  if (['dismissed', 'resolved'].includes(st)) return { text: `This incident is ${st}. Reopen it only if new evidence arrives.`, basis: 'status recorded by an analyst' };
  if (st === 'new' && !b.state.acknowledged) return { text: 'Acknowledge the incident and take it, then review the strongest detection and its linked events.', basis: 'workflow: nobody has acknowledged it yet' };
  if (conclusion && conclusion.value === 'attack_confirmed') return { text: 'An analyst confirmed an attack. Record what was found and done, and request any response through the Response Actions workflow (each needs review and approval).', basis: 'analyst conclusion' };
  return { text: g[0] || 'Review the linked events of the strongest detection.', basis: g[0] ? 'rule-based guidance for the telemetry areas involved (generic, not model output)' : 'default' };
};

module.exports = (app, h) => {
  const wrap = (fn) => async (req) => {
    const id = String(req.params.id || ''); if (!ID.test(id)) return { __status: 400, error: 'incident id is not valid' };
    try { const b = await bundle(id); if (b.missing) return { __status: 404, error: 'no such incident' }; if (b.inc.merged_into) return { __status: 404, merged_into: b.inc.merged_into, error: 'this incident was merged into ' + b.inc.merged_into }; return await fn(b, req, id); }
    catch (e) { if (/UNKNOWN_TABLE|does not exist/i.test(String(e.message))) return { __status: 503, error: 'incidents are not set up yet: apply migration 009 (db/clickhouse/migrations/009_incidents.sql) and its grants' }; throw e; }
  };
  const header = (b, req) => {
    const i = b.inc; const co = corrections(b.actions); const concl = Mo.conclusionOf(b.actions); const first = M.iso(i.first_ts); const last = M.iso(i.last_ts); const dur = Date.parse(last) - Date.parse(first);
    return { incident_id: i.incident_id, title: (co.title || {}).value || i.title, system_title: i.title, status: b.state.status, status_by: b.state.status_by, status_ts: M.iso(b.state.status_ts), assignee: b.state.assignee, assigned_by: b.state.assigned_by, due_ts: b.state.due_ts, overdue: b.state.overdue, acknowledged: b.state.acknowledged,
      first_detected: first, latest_activity: last, duration_s: Number.isFinite(dur) ? Math.round(dur / 1000) : null, alert_count: Number(i.alert_count), synthetic: Number(i.synthetic), conclusion: concl, corrections: co,
      new_evidence_since_last_action: b.actions.length ? M.iso(i.last_ts) > M.iso(b.actions[b.actions.length - 1].ts) : false, generated: new Date().toISOString(), notes: b.notes, label: LABEL,
      can: { triage: auth.can(req.user.role, 'triage'), ai: auth.can(req.user.role, 'ai'), respond: auth.can(req.user.role, 'respond'), feedback: auth.can(req.user.role, 'feedback') } };
  };
  const inventoryNames = async () => (await ch.query('SELECT anyLast(hostname) AS hostname FROM siem.assets GROUP BY asset_id LIMIT 5000').catch(() => [])).map((r) => r.hostname).filter(Boolean);

  const SECTIONS = {
    overview: async (b, req) => {
      const i = b.inc; const d = b.detail; const concl = Mo.conclusionOf(b.actions); const indicators = O.indicatorsOf({ alerts: b.alerts, members: b.members, network: b.network }); const compromise = O.compromiseOf(concl, indicators);
      const risk = R.riskBreakdown(i, d, b.members); const conf = R.confidenceBreakdown(i, d, b.members); const gaps = R.gapsOf({ members: b.members, events: b.events, eventIdsWanted: b.eventIds, assets: b.assets, network: b.network, detail: d, ipOwner: b.ipOwner });
      const note = Mo.notificationsOf(b.notifications); const ev = Mo.evidenceOf({ members: b.members, alerts: b.alerts, events: b.events, eventIdsWanted: b.eventIds });
      const targetHost = (() => { const m = new Map(); for (const x of b.members) if (x.hostname) m.set(x.hostname, (m.get(x.hostname) || 0) + 1); const top = [...m.entries()].sort((a, c) => c[1] - a[1])[0]; return top ? { value: top[0], more: m.size - 1, basis: 'the host the alerts were raised on' } : { value: null, why: 'No alert carries a host.' }; })();
      const outcome = { attempt: 'Attempt observed: the detections show activity was seen. They do not show it succeeded.', firewall: b.network.firewall, compromise };
      const summary = Mo.whatHappened({ inc: i, detail: d, network: b.network, detections: b.detections, assets: b.assets, outcome: { label: compromise.label } });
      return { header: header(b, req), summary,
        facts: { source: b.network.source, destination: b.network.destination, direction: b.network.direction, signature: b.network.signature, firewall_action: { value: b.network.firewall.state === 'unknown' ? null : b.network.firewall.state, why: b.network.firewall.state === 'unknown' ? b.network.firewall.text : '', text: b.network.firewall.text }, target_asset: targetHost, ports: b.network.ports },
        concepts: { severity: R.severityView(i, d), risk, confidence: conf, priority: R.priorityView(d), firewall_outcome: b.network.firewall, compromise },
        outcome, affected_assets: b.assets.map((a) => ({ ...a, href: M.LINK.host(a.asset_id) })), evidence: ev.counts, detections_count: b.detections.length, notification_summary: { total: note.length, delivered: note.filter((n) => n.confirmed).length, not_delivered: note.filter((n) => !n.confirmed).length }, notifications: note, gaps,
        next_step: nextStepOf(b, concl), analyst: { status: b.state.status, assignee: b.state.assignee, acknowledged: b.state.acknowledged, conclusion: concl, notes: Mo.notes(b.actions).length }, alert_policy: d.alert_policy || null, tactics: d.tactics || [], stage: i.stage };
    },
    evidence: async (b, req) => { const ev = Mo.evidenceOf({ members: b.members, alerts: b.alerts, events: b.events, eventIdsWanted: b.eventIds }); return { header: header(b, req), ...ev, entities: b.detail.entities, truncated: Number(b.inc.alert_count) > b.members.length, note: 'Every row is a stored record. "Not found" means the record is outside retention or was never stored; the alert that points to it is still shown.', stored_note: Number(b.inc.alert_count) > b.members.length ? `Only ${b.members.length} of ${b.inc.alert_count} alerts are stored with this incident (the highest-level and the most recent).` : '' }; },
    timeline: async (b, req) => {
      const history = Mo.historyOf(b.actions); const note = Mo.notificationsOf(b.notifications); const kind = Mo.TL_KINDS.includes(req.query.kind) ? req.query.kind : '';
      const all = Mo.timelineOf({ detail: b.detail, events: b.events, history, notifications: note, analyses: b.analyses }); const rows = kind ? all.filter((x) => x.kind === kind) : all;
      const counts = Object.fromEntries(Mo.TL_KINDS.map((k) => [k, all.filter((x) => x.kind === k).length]));
      return { header: header(b, req), rows, total: rows.length, counts, kind, truncated: !!b.detail.timeline_truncated, note: 'Detections come from stored alerts (repeated alerts are grouped with a count), events from the linked records, and analyst, notification and AI entries from their own audit records. Times are UTC.' };
    },
    network: async (b, req) => ({ header: header(b, req), network: b.network, hosts_seen: b.assets.map((a) => ({ asset_id: a.asset_id, hostname: a.hostname, ips: a.ips })),
      limits: ['These flows are built from the addresses and ports on the linked alerts and events, not from network flow records.', 'A flow with no recorded firewall action does not say the traffic was allowed or blocked.', 'Direction is inferred from address ranges unless a record states it.'] }),
    // the blast radius graph: only entities that records of THIS incident name (src/incident/blast.js); needs the same permission as every other section (read)
    blast: async (b, req) => ({ header: header(b, req), ...Blast.build({ incident: { incident_id: b.inc.incident_id, alert_count: Number(b.inc.alert_count) }, members: b.members, alerts: b.alerts, events: b.events, assets: b.assets, ipOwner: b.ipOwner, eventsWanted: b.eventIds.length, limit: parseInt(req.query.limit, 10) || undefined }) }),
    detections: async (b, req) => ({ header: header(b, req), detections: b.detections, kinds: Object.fromEntries(Object.entries(O.KIND).map(([k, v]) => [k, { label: v[0], explanation: v[1] }])), total: b.detections.length,
      note: 'Severity is the detection\'s own band. "Risk points" is its level × 5: the amount it contributes to the incident risk when it is the highest-level detection (the incident risk is calculated on the overview). Threshold is shown only where the alert recorded one.' }),
    assets: async (b, req) => {
      const ids = b.assets.map((a) => a.asset_id); const soft = async (fn) => { try { return await fn(); } catch { return null; } };
      const vulns = ids.length ? await soft(() => { const { VULN_CTE } = require('./intel'); return ch.query(`${VULN_CTE} SELECT asset_id, countIf(severity = 'critical') AS critical, countIf(severity = 'high') AS high, countIf(exploit_known = 1) AS exploited, count() AS total, toString(max(last_seen)) AS last_at FROM f WHERE status IN ('open', 'in_progress', 'acknowledged') AND scope = 'host' AND asset_id IN {a:Array(String)} GROUP BY asset_id`, { a: ids }); }) : [];
      const cfg = ids.length ? await soft(() => ch.query("SELECT asset_id, check_id, any(title) AS title, argMax(severity, ts) AS severity, toString(max(ts)) AS seen_at FROM siem.config_risks WHERE scope = 'server' AND asset_id IN {a:Array(String)} AND severity IN ('critical', 'high') AND ts > now() - INTERVAL 7 DAY GROUP BY asset_id, check_id LIMIT 100", { a: ids })) : [];
      const ports = ids.length ? await soft(async () => { const { helpers } = require('./ports'); const all = await helpers.listeners({}); const approved = await helpers.approvedPorts().catch(() => []); return all.filter((l) => ids.includes(l.asset_id)).map((l) => ({ ...l, exposure: helpers.exposure(l.ip), ...helpers.assess(l, approved) })).filter((l) => l.exposure !== 'localhost' && ['risky', 'review'].includes(l.verdict)); }) : [];
      const other = ids.length ? await soft(() => ch.query('SELECT asset_id, count() AS n, countIf(level >= 10) AS high FROM siem.alerts WHERE asset_id IN {a:Array(String)} AND ts > now() - INTERVAL 7 DAY GROUP BY asset_id', { a: ids })) : [];
      const by = (rows, k = 'asset_id') => { const m = new Map(); for (const r of rows || []) { if (!m.has(r[k])) m.set(r[k], []); m.get(r[k]).push(r); } return m; };
      const v = by(vulns); const c = by(cfg); const p = by(ports); const o = by(other);
      return { header: header(b, req), assets: b.assets.map((a) => ({ ...a, href: M.LINK.host(a.asset_id), in_incident_alerts: b.members.filter((m) => m.asset_id === a.asset_id).length,
        vulnerabilities: vulns === null ? { unavailable: true } : (v.get(a.asset_id) || [])[0] ? { critical: Number(v.get(a.asset_id)[0].critical), high: Number(v.get(a.asset_id)[0].high), exploited: Number(v.get(a.asset_id)[0].exploited), total: Number(v.get(a.asset_id)[0].total), last: M.iso(v.get(a.asset_id)[0].last_at) } : { none_open: true, note: 'No open finding. This covers only hosts that send a software inventory.' },
        config_failures: cfg === null ? { unavailable: true } : (c.get(a.asset_id) || []).map((x) => ({ check_id: x.check_id, title: x.title, severity: x.severity, seen: M.iso(x.seen_at) })),
        exposed_services: ports === null ? { unavailable: true } : (p.get(a.asset_id) || []).slice(0, 8).map((x) => ({ service: x.service, port: Number(x.port), verdict: x.verdict, bind: x.ip || 'all interfaces' })),
        alerts_7d: other === null ? null : Number(((o.get(a.asset_id) || [])[0] || {}).n || 0) })),
        unmapped: { alerts_without_asset: b.members.filter((m) => !m.asset_id).length, addresses: [...b.network.sources, ...b.network.destinations].map((x) => x.value).filter((ip) => !b.ipOwner.has(ip) && !/^(0\.0\.0\.0|127\.)/.test(ip)).slice(0, 10) },
        note: 'Context comes from the inventory, host attributes, the vulnerability feed match, configuration scans and the latest socket snapshot. A missing value is shown as unavailable, never as safe; none of it changes the incident\'s scores.' };
    },
    ai: async (b, req) => {
      const requests = b.actions.filter((x) => x.action === 'ai_requested').reverse(); const failures = b.actions.filter((x) => x.action === 'ai_failed').reverse(); const model = await require('../modelstatus').modelStatus();
      const v = AI.aiView({ incident: b.inc, detail: b.detail, members: b.members, alerts: b.alerts, events: b.events, analyses: b.analyses, requests, failures, inventoryNames: await inventoryNames(), model });
      return { header: header(b, req), ai: { ...v, enabled: aiOn(), can_request: auth.can(req.user.role, 'ai'), will_send: 'The model is given only this incident\'s alert groups (rule, level, time, host, user, addresses, ATT&CK tactics the rules mapped) as numbered lines. It is not given raw events, credentials or anything outside the incident.', current_hash: b.inc.evidence_hash } };
    },
    actions: async (b, req) => {
      const d = b.detail; const history = Mo.historyOf(b.actions); const concl = Mo.conclusionOf(b.actions); const st = b.state.status; const closed = ['dismissed', 'resolved'].includes(st);
      let responses = []; let respNote = '';
      try { responses = await ch.query('SELECT action_id, toString(created_ts) AS created_at, toString(updated_ts) AS updated_at, action, target, impact, status, requested_by, reason, decided_by, outcome_note, alert_id, incident_id FROM siem.response_actions FINAL WHERE incident_id = {id:String} OR alert_id IN (SELECT alert_id FROM siem.incident_members FINAL WHERE incident_id = {id:String}) ORDER BY updated_ts DESC LIMIT 50', { id: b.inc.incident_id }); }
      catch (e) { respNote = missing(e) ? 'Response actions could not be listed (a migration is missing).' : /incident_id/i.test(String(e.message)) ? 'Links created from an incident need migration 019.' : 'Response actions could not be read.'; }
      const allowed = (a) => ({ acknowledge: !closed, review: st === 'new', escalate: ['new', 'investigating'].includes(st), resolve: !closed, dismiss: !closed, reopen: closed, assign: !closed, set_due: !closed, conclude: true, note: true, correct: true })[a];
      return { header: header(b, req), workflow: { status: st, available: Object.fromEntries(['acknowledge', 'review', 'escalate', 'resolve', 'dismiss', 'reopen', 'assign', 'set_due', 'conclude', 'note', 'correct'].map((a) => [a, allowed(a)])), assignable: assignees.list(), conclusions: Mo.CONCLUSIONS,
        rules: { note_required: ['escalate', 'dismiss', 'resolve', 'note', 'correct', 'conclude'], confirm_required: ['conclude:attack_confirmed'], attack_note_min: 15 }, conclusion: concl, owner: { assignee: b.state.assignee, due_ts: b.state.due_ts, overdue: b.state.overdue }, acknowledged: b.state.acknowledged },
        notes: Mo.notes(b.actions), history, snapshot_now: Mo.snapshotOf(b.inc),
        recommended: { generic: d.guidance || null, note: 'Rule-based guidance for the telemetry areas involved. Every contain step is advice for an authorised analyst; this system performs none. Do not disrupt a production system before checking the verify list.' },
        response_actions: responses.map((x) => ({ ...x, link: x.incident_id === b.inc.incident_id ? 'incident' : 'alert' })), response_note: respNote, response_page: '#/response',
        safety: 'Nothing on this page blocks traffic, isolates a host or runs a command. A response action is a REQUEST that needs a written reason and a second person\'s approval on the Response Actions page.' };
    },
    events: async (b, req) => {
      const off = Math.max(0, parseInt(req.query.offset || '0', 10) || 0); const lim = 25; const view = b.events.map(Mo.rawEventView);
      return { header: header(b, req), events: view.slice(off, off + lim), total: view.length, limit: lim, offset: off, missing: b.eventIds.filter((id) => !b.events.some((e) => e.event_id === id)).slice(0, 50), missing_total: b.eventIds.length - b.events.length,
        sanitised: 'Raw content is sanitised for display: secrets and credentials are replaced with [REDACTED], control characters are removed and long values are cut. The stored records are unchanged. Use the event link to open the stored record.' };
    },
  };

  app.get('/incident/:id/:tab', ...h('read', wrap(async (b, req) => {
    const tab = String(req.params.tab); if (!TABS.includes(tab)) return { __status: 404, error: 'unknown section; one of ' + TABS.join(', ') };
    audit.log(req, 'incident.investigate', b.inc.incident_id, tab); return SECTIONS[tab](b, req);
  })));

  // an analyst asks for an AI analysis of THIS incident. The request is recorded at once (audit trail), the model runs in the background and the page polls GET /incident/:id/ai.
  let active = 0;
  app.post('/incident/:id/ai/analyze', ...h('ai', wrap(async (b, req, id) => {
    if (!aiOn()) return { status: 'error', kind: 'disabled', error: 'AI analysis is turned off on this server (AI_ENABLED, OLLAMA_URL, OLLAMA_MODEL). The investigation is unaffected.' };
    if (['dismissed', 'resolved'].includes(b.state.status) && !(req.body || {}).confirm) return { __status: 409, error: `this incident is ${b.state.status}; confirm to analyse it anyway` };
    const requests = b.actions.filter((x) => x.action === 'ai_requested').reverse(); const failures = b.actions.filter((x) => x.action === 'ai_failed').reverse(); const job = AI.jobOf(requests, b.analyses, Date.now(), failures);
    if (job && job.state === 'running') return { status: 'running', already: true };
    if (active >= 2) return { __status: 429, error: 'other analyses are already running; try again in a few minutes' };
    const row = { action_id: 'ia-' + crypto.randomBytes(6).toString('hex'), incident_id: id, ts: ch.ts(new Date()), user: req.user.name, role: req.user.role, action: 'ai_requested', new_status: '', reason: '', note: '', data: JSON.stringify({ model: 'configured local model', evidence_hash: b.inc.evidence_hash, snapshot: Mo.snapshotOf(b.inc) }) };
    await ch.insert('incident_actions', [row]); audit.log(req, 'incident.ai_request', id, `evidence ${b.inc.evidence_hash}`);
    active++;
    // when the AI service itself wrote the outcome (ok, unavailable, failed, invalid) it is in siem.incident_analyses; anything else (unreachable, refused, old service) is recorded HERE, so the page never waits for a result that cannot come
    const failed = async (kind, detail) => { audit.log(req, 'incident.ai_result', id, kind + (isAdmin(req) && detail ? ': ' + String(detail).slice(0, 160) : ''), 'failed'); await ch.insert('incident_actions', [{ action_id: 'ia-' + crypto.randomBytes(6).toString('hex'), incident_id: id, ts: ch.ts(new Date()), user: req.user.name, role: req.user.role, action: 'ai_failed', new_status: '', reason: '', note: '', data: JSON.stringify({ kind, detail: String(detail || '').slice(0, 200) }) }]).catch(() => {}); };
    rec.postJson(GW() + '/v1/incident/analyze', { 'X-Service-Token': TOKEN(), 'Content-Type': 'application/json' }, JSON.stringify({ incident_id: id }), 600000)
      .then(async (r) => { const j = r.json || {}; if (r.status === 200 && ['ok', 'unavailable', 'failed', 'invalid'].includes(j.status)) { audit.log(req, 'incident.ai_result', id, j.status, j.status === 'ok' ? undefined : 'failed'); return; } await failed(r.status === 401 ? 'unauthorized' : r.status === 404 || r.status === 405 ? 'old_service' : r.status === 503 ? 'disabled' : 'rejected', j.error || j.detail); })
      .catch((e) => failed(e.name === 'TimeoutError' || e.name === 'AbortError' ? 'timeout' : 'unreachable', e.message))
      .finally(() => { active--; });
    return { status: 'running', requested_ts: new Date().toISOString() };
  })));
};
module.exports._pure = { corrections, nextStepOf, TABS };
