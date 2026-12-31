'use strict';
// Alert tracker (docs/alert-tracker.md): one tracker record per alert, its hash-chained history, analyst actions, reports, and Jira synchronisation health.
//  * The tracker record and the Jira link are written by the ai service (siem_ai). This file writes ONLY analyst actions into siem.alert_tracker_events, the Jira operations that follow them
//    into siem.jira_outbox, and (for compatibility with the pages that read it) a mirror row in siem.alert_status. It never calls Jira and never touches siem.alerts.
//  * A Jira issue existing is NOT handling: the lifecycle states (tracked, acknowledged, reviewed, action_taken, closed) come only from analyst events.
//  * Every write is checked against the caller's role (auth.can), the alert's state and the closure rules in tracker/model.js, and appended with a hash chain so edits are detectable.
const ch = require('../ch');
const audit = require('../audit');
const auth = require('../auth');
const assignees = require('../assignees');
const M = require('../tracker/model');

const KEY = process.env.TRACKER_AUDIT_KEY || '';
const JIRA_COMMENTS = String(process.env.TRACKER_JIRA_COMMENTS || 'true').toLowerCase() !== 'false';
const ID = /^[A-Za-z0-9_.:-]{1,80}$/;
const SEV = ['low', 'medium', 'high', 'critical'];
const tableMsg = 'the alert tracker is not set up yet: apply migration 036 (db/clickhouse/migrations/036_alert_tracker.sql) and its grants (db/clickhouse/grants/alert_tracker.grant.sql)';
const MISSING = /UNKNOWN_TABLE|doesn't exist|does not exist/i;

// per-alert current state, from the history (mirrors M.derive; test/tracker.test.cjs pins them together)
const STATE = `(SELECT alert_id, maxIf(seq, action = 'reopen') AS rq, maxIf(seq, action = 'acknowledge') AS ack_seq, maxIf(seq, action = 'review') AS rev_seq, maxIf(seq, action = 'action') AS act_seq,
  argMaxIf(action, seq, action IN ('close', 'reopen')) AS lastclose, argMaxIf(action, seq, action IN ('request_close', 'reject_close', 'close', 'reopen')) AS lastreq,
  argMaxIf(JSONExtractString(data, 'assignee'), seq, action = 'assign') AS assignee, argMaxIf(JSONExtractString(data, 'due_ts'), seq, action = 'set_due') AS due_raw,
  minIf(ts, action = 'acknowledge') AS first_ack, minIf(ts, action = 'review') AS first_review, minIf(ts, action = 'action') AS first_action, maxIf(ts, action = 'close') AS closed_ts,
  argMaxIf(reason, seq, action = 'close') AS close_reason, count() AS n_events, max(ts) AS last_event_ts
  FROM siem.alert_tracker_events GROUP BY alert_id)`;
const OUTBOX = `(SELECT alert_id, countIf(status = 'dead') AS ob_dead, countIf(status = 'unsupported') AS ob_unsupported, countIf(status IN ('pending', 'sending')) AS ob_queued, count() AS ob_total FROM siem.jira_outbox FINAL GROUP BY alert_id)`;
const BASE = `(SELECT t.alert_id AS alert_id, t.alert_ts AS alert_ts, t.created_ts AS created_ts, t.source AS source, t.rule_id AS rule_id, t.level AS level, t.severity AS severity, t.description AS description,
  t.asset_id AS asset_id, t.hostname AS hostname,
  multiIf(s.lastclose = 'close', 'closed', s.act_seq > s.rq, 'action_taken', s.rev_seq > s.rq, 'reviewed', s.ack_seq > s.rq, 'acknowledged', s.rq > 0, 'reopened', 'tracked') AS state,
  s.assignee AS assignee, (s.lastreq = 'request_close') AS pending_close, s.first_ack AS first_ack, s.first_review AS first_review, s.first_action AS first_action, s.closed_ts AS closed_ts, s.close_reason AS close_reason,
  s.last_event_ts AS last_event_ts, s.n_events AS n_events,
  if(s.due_raw != '', parseDateTimeBestEffortOrZero(s.due_raw, 'UTC'), toDateTime(t.alert_ts, 'UTC') + toIntervalHour(multiIf(t.severity = 'critical', {sla_critical:UInt32}, t.severity = 'high', {sla_high:UInt32}, t.severity = 'medium', {sla_medium:UInt32}, {sla_low:UInt32}))) AS due_at,
  j.issue_key AS jira_key, j.issue_url AS jira_url, j.sync_state AS jira_sync_state, j.jira_status AS jira_status, j.jira_done AS jira_done, j.last_error AS jira_error,
  o.ob_dead AS ob_dead, o.ob_unsupported AS ob_unsupported, o.ob_queued AS ob_queued, o.ob_total AS ob_total
  FROM siem.alert_tracker AS t FINAL LEFT JOIN ${STATE} AS s ON s.alert_id = t.alert_id
  LEFT JOIN (SELECT alert_id, issue_key, issue_url, sync_state, jira_status, jira_done, last_error FROM siem.alert_jira FINAL) AS j ON j.alert_id = t.alert_id LEFT JOIN ${OUTBOX} AS o ON o.alert_id = t.alert_id)`;
const jiraView = (r) => (r.jira_key ? (r.ob_dead || r.ob_unsupported || r.jira_sync_state === 'error' ? 'attention' : r.ob_queued ? 'syncing' : 'linked')
  : r.ob_dead ? 'failed' : r.ob_unsupported ? 'unsupported' : r.ob_queued ? 'queued' : r.ob_total ? 'none' : 'not_sent');
const slaParams = () => { const s = M.slaHours(); return { sla_critical: s.critical, sla_high: s.high, sla_medium: s.medium, sla_low: s.low }; };
const NAME = /^[A-Za-z0-9._@-]{1,64}$/;

const locks = new Map();        // one writer per alert inside this process: two clicks at once must not both take the same sequence number
async function withLock(id, fn) {
  const prev = locks.get(id) || Promise.resolve();
  let release; const mine = new Promise((r) => { release = r; });
  const tail = prev.then(() => mine);
  locks.set(id, tail);
  await prev;
  try { return await fn(); } finally { release(); if (locks.get(id) === tail) locks.delete(id); }
}

const EV_COLS = 'event_id, alert_id, seq, ts, actor, actor_type, role, action, from_state, to_state, reason, note, data, prev_hash, hash';

async function loadEvents(id) { return ch.query(`SELECT ${EV_COLS} FROM siem.alert_tracker_events WHERE alert_id = {id:String} ORDER BY seq, ts LIMIT 2000`, { id }); }

/** Append one event after the current last one (hash-chained). Returns the stored event. */
async function appendEvent(id, events, ev) {
  const last = events.length ? events[events.length - 1] : null;
  let ms = Date.now();
  if (last) ms = Math.max(ms, Date.parse(String(last.ts).replace(' ', 'T') + 'Z') + 1);      // strictly later than the previous event
  const row = { event_id: `te-${id}-${last ? Number(last.seq) + 1 : 1}`, alert_id: id, seq: last ? Number(last.seq) + 1 : 1, ts: ch.ts(new Date(ms)), actor: ev.actor, actor_type: ev.actor_type, role: ev.role || '', action: ev.action,
    from_state: ev.from_state || '', to_state: ev.to_state || '', reason: ev.reason || '', note: ev.note || '', data: JSON.stringify(ev.data || {}), prev_hash: last ? last.hash : '' };
  row.hash = M.chainHash(KEY, row.prev_hash, row);
  await ch.insert('alert_tracker_events', [row]);
  return row;
}

async function queueJira(id, ev, row, derivedBefore) {
  // only alerts that are in the Jira flow (a create operation exists) get follow-up operations; each is keyed by the event, so a replay cannot queue it twice
  const create = await ch.query('SELECT status FROM siem.jira_outbox FINAL WHERE dedupe_key = {k:String}', { k: id + ':create' });
  if (!create.length) return 'not in the Jira flow';
  const rows = []; const base = { alert_id: id, status: 'pending', attempts: 0, next_attempt_ts: row.ts, last_error: '', http_status: 0, created_ts: row.ts, sent_ts: '1970-01-01 00:00:00.000', updated_ts: row.ts };
  const st = M.JIRA_STATE_OF[row.action];
  if (st) rows.push({ ...base, dedupe_key: `${id}:t${row.seq}`, kind: 'transition', payload: JSON.stringify({ state: st, seq: row.seq }) });
  if (JIRA_COMMENTS && ['review', 'action', 'close', 'reopen'].includes(row.action)) {
    const d = M.parseJ(row.data);
    const text = `[SIEM alert tracker] ${row.actor} (${row.role}) ${row.action === 'close' ? 'closed the alert as ' + row.reason + (d.approved_by ? ' (requested by ' + d.requested_by + ', approved by ' + d.approved_by + ')' : '') : row.action === 'action' ? 'recorded an action taken' : row.action === 'review' ? 'recorded a review' : 'reopened the alert'}: ${row.note}`.slice(0, 1800);
    rows.push({ ...base, dedupe_key: `${id}:c${row.seq}`, kind: 'comment', payload: JSON.stringify({ text, seq: row.seq }) });
  }
  if (rows.length) await ch.insert('jira_outbox', rows);
  return rows.length ? 'queued' : 'nothing to send';
}

async function mirror(req, id, row, assignee) {
  // keeps the older per-alert status (siem.alert_status, read by other pages) in step; the tracker history is the record, this is a compatibility copy
  const status = M.mirrorStatus(row.action, row.reason);
  if (!status && row.action !== 'assign') return;
  const cur = (await ch.query('SELECT argMax(status, updated_ts) AS s FROM siem.alert_status WHERE alert_id = {id:String}', { id }))[0];
  await ch.insert('alert_status', [{ alert_id: id, status: status || (cur && cur.s) || 'new', assignee: String(assignee || '').slice(0, 80), note: `tracker: ${row.action}${row.reason ? ' (' + row.reason + ')' : ''} - ${row.note}`.slice(0, 1000), updated_by: req.user.name, updated_ts: ch.ts(new Date()) }]);
}

const num = (v) => (v === null || v === undefined || Number.isNaN(Number(v)) ? null : Math.round(Number(v)));

module.exports = (app, h) => {
  const guard = (fn) => async (req, res) => {
    try { return await fn(req, res); } catch (e) {
      if (MISSING.test(String(e.message))) return { __status: 503, error: tableMsg };
      throw e;
    }
  };

  app.get('/tracker', ...h('read', guard(async (req) => {
    const q = req.query; const p = { ...slaParams() }; const c = [];
    const view = String(q.view || 'open');
    const OPENC = "state != 'closed'";
    if (view === 'open') c.push(OPENC);
    else if (view === 'assigned') c.push(OPENC, "assignee != ''");
    else if (view === 'unassigned') c.push(OPENC, "assignee = ''");
    else if (view === 'overdue') c.push(OPENC, 'due_at < now()');
    else if (view === 'closed') c.push("state = 'closed'");
    else if (view === 'pending_close') c.push(OPENC, 'pending_close = 1');
    if (M.STATES.includes(String(q.state || ''))) { p.st = q.state; c.push('state = {st:String}'); }
    const sev = String(q.severity || '').split(',').filter((x) => SEV.includes(x)); if (sev.length) { p.sev = sev; c.push('severity IN {sev:Array(String)}'); }
    const asg = String(q.assignee || '');
    if (asg === 'me') { p.me = req.user.name; c.push('assignee = {me:String}'); } else if (asg === 'none') c.push("assignee = ''"); else if (asg && NAME.test(asg)) { p.asg = asg; c.push('assignee = {asg:String}'); }
    const jira = String(q.jira || '');
    if (jira === 'linked') c.push("jira_key != ''"); else if (jira === 'none') c.push("jira_key = '' AND ob_queued = 0");
    else if (jira === 'failed') c.push('(ob_dead > 0 OR ob_unsupported > 0 OR jira_sync_state = \'error\')');
    else if (jira === 'drift') c.push("jira_done = 1 AND state != 'closed'");
    if (q.from && !isNaN(Date.parse(q.from))) { p.t_from = ch.ts(new Date(q.from)); c.push('alert_ts >= {t_from:DateTime64(3)}'); }
    if (q.to && !isNaN(Date.parse(q.to))) { p.t_to = ch.ts(new Date(q.to)); c.push('alert_ts <= {t_to:DateTime64(3)}'); }
    if (q.q) { p.q = String(q.q).slice(0, 120); c.push('(positionCaseInsensitive(description, {q:String}) > 0 OR positionCaseInsensitive(alert_id, {q:String}) > 0 OR positionCaseInsensitive(rule_id, {q:String}) > 0 OR positionCaseInsensitive(hostname, {q:String}) > 0 OR positionCaseInsensitive(jira_key, {q:String}) > 0)'); }
    const lim = Math.min(Math.max(parseInt(q.limit || '25', 10) || 25, 1), 100); const off = Math.max(parseInt(q.offset || '0', 10) || 0, 0);
    const order = q.sort === 'newest' ? 'alert_ts DESC' : q.sort === 'severity' ? "indexOf(['low','medium','high','critical'], severity) DESC, alert_ts" : q.sort === 'updated' ? 'last_event_ts DESC' : 'due_at ASC, alert_ts';
    const wh = c.length ? 'WHERE ' + c.join(' AND ') : '';
    const [rows, tot, fac] = await Promise.all([
      ch.query(`SELECT alert_id, alert_ts, created_ts, source, rule_id, level, severity, description, asset_id, hostname, state, assignee, pending_close, close_reason, closed_ts, due_at, due_at < now() AND state != 'closed' AS overdue,
          jira_key, jira_url, jira_sync_state, jira_status, jira_done, jira_error, ob_dead, ob_unsupported, ob_queued, ob_total, last_event_ts FROM ${BASE} ${wh} ORDER BY ${order} LIMIT {lim:UInt32} OFFSET {off:UInt32}`, { ...p, lim, off }),
      ch.query(`SELECT count() AS n FROM ${BASE} ${wh}`, p),
      ch.query(`SELECT state, count() AS n, countIf(state != 'closed' AND due_at < now()) AS overdue, countIf(state != 'closed' AND assignee = '') AS unassigned, countIf(state != 'closed' AND pending_close = 1) AS pending_close,
          countIf(ob_dead > 0 OR ob_unsupported > 0 OR jira_sync_state = 'error') AS jira_attention, countIf(jira_done = 1 AND state != 'closed') AS jira_drift FROM ${BASE} GROUP BY state`, slaParams()),
    ]);
    const f = { by_state: {}, overdue_open: 0, unassigned_open: 0, pending_close: 0, jira_attention: 0, jira_drift: 0 };
    for (const r of fac) { f.by_state[r.state] = Number(r.n); f.overdue_open += Number(r.overdue); f.unassigned_open += Number(r.unassigned); f.pending_close += Number(r.pending_close); f.jira_attention += Number(r.jira_attention); f.jira_drift += Number(r.jira_drift); }
    return { total: Number(tot[0].n), limit: lim, offset: off, facets: f, rows: rows.map((r) => ({ ...r, overdue: Number(r.overdue) === 1, pending_close: Number(r.pending_close) === 1, jira: jiraView(r), closed_ts: M.nz(r.closed_ts) })),
      note: 'The state comes only from recorded analyst actions. A Jira issue linked to an alert is shown separately and does not mean the alert was handled.' };
  }), { csv: { name: 'alert-tracker', pageSize: 100, columns: ['alert_id', 'alert_ts', 'severity', 'rule_id', 'hostname', 'asset_id', 'description', 'state', 'assignee', 'due_at', 'overdue', 'close_reason', 'closed_ts', 'jira_key', 'jira', 'jira_status'] } }));

  app.get('/tracker/:id', ...h('read', guard(async (req) => {
    const id = String(req.params.id);
    if (!ID.test(id)) return { __status: 400, error: 'not an alert id' };
    const t = (await ch.query('SELECT * FROM siem.alert_tracker FINAL WHERE alert_id = {id:String}', { id }))[0];
    if (!t) return { __status: 404, error: 'this alert is not tracked (it may be below the tracking threshold, or not seen yet)' };
    const [events, link, outbox, src, inc] = await Promise.all([
      loadEvents(id),
      ch.query('SELECT issue_key, issue_url, sync_state, jira_status, jira_done, last_error, last_poll_ts, linked_ts FROM siem.alert_jira FINAL WHERE alert_id = {id:String}', { id }),
      ch.query('SELECT dedupe_key, kind, status, attempts, next_attempt_ts, last_error, http_status, created_ts, sent_ts FROM siem.jira_outbox FINAL WHERE alert_id = {id:String} ORDER BY created_ts LIMIT 100', { id }),
      ch.query('SELECT count() AS n FROM siem.alerts WHERE alert_id = {id:String}', { id }),
      ch.query("SELECT m.incident_id AS incident_id, i.title AS title, i.severity AS severity FROM siem.incident_members AS m FINAL INNER JOIN siem.incidents AS i FINAL ON i.incident_id = m.incident_id WHERE m.alert_id = {id:String} AND i.merged_into = '' LIMIT 5", { id }).catch(() => []),
    ]);
    const d = M.derive(events);
    const chain = M.verifyChain(events, KEY);
    const due = d.due_ts || new Date(Date.parse(String(t.alert_ts).replace(' ', 'T') + 'Z') + M.slaHours()[t.severity] * 3600000).toISOString();
    const L = link[0] || null;
    return { tracker: t, state: d.state, derived: { assignee: d.assignee, due_ts: due, due_is_default: !d.due_ts, overdue: M.isOverdue(due, d.state), pending_close: d.pending_close, closure: d.closure, first: d.first },
      events: events.map((e) => ({ ...e, data: M.parseJ(e.data) })), chain, source_alert_present: Number(src[0].n) > 0,
      jira: { link: L ? { ...L, jira_done: Number(L.jira_done) === 1 } : null, outbox, drift: !!(L && Number(L.jira_done) === 1 && d.state !== 'closed'),
        note: 'A Jira issue is a copy of the alert for coordination. It does not show that the alert was reviewed, acted on or closed; only the history above does.' },
      incident: inc[0] || null, allowed: M.allowedActions({ role: req.user.role, user: req.user.name, severity: t.severity, derived: d, can: auth.can, hasJiraLink: !!L || outbox.some((o) => o.kind === 'create' && ['pending', 'sending', 'sent'].includes(o.status)) }) };
  })));

  app.post('/tracker/:id/actions', ...h('read', guard(async (req) => {
    const id = String(req.params.id); const b = req.body || {}; const action = String(b.action || '');
    if (!ID.test(id)) return { __status: 400, error: 'not an alert id' };
    return withLock(id, async () => {
      const t = (await ch.query('SELECT severity FROM siem.alert_tracker FINAL WHERE alert_id = {id:String}', { id }))[0];
      if (!t) return { __status: 404, error: 'this alert is not tracked' };
      const events = await loadEvents(id);
      if (!events.length) return { __status: 409, error: 'this alert has no history yet (its tracking is still being set up)' };
      const verdict = M.verifyChain(events, KEY);
      if (verdict.status === 'broken') return { __status: 409, error: 'the history of this alert failed its integrity check (' + (verdict.problems[0] || {}).problem + '); no change is accepted until an administrator has looked at it' };
      const derived = M.derive(events);
      const bad = M.check(action, { role: req.user.role, user: req.user.name, severity: t.severity, derived, input: b, can: auth.can, assignable: assignees.assignable() });
      if (bad) return { __status: bad.status, error: bad.error };
      let linkState = null;
      if (action === 'jira_dispatch') {
        const link = await ch.query('SELECT issue_key FROM siem.alert_jira FINAL WHERE alert_id = {id:String}', { id });
        if (link.length) return { __status: 409, error: 'this alert is already linked to ' + link[0].issue_key };
        const cr = (await ch.query('SELECT dedupe_key, alert_id, kind, status, attempts, next_attempt_ts, last_error, http_status, payload, created_ts, sent_ts, updated_ts FROM siem.jira_outbox FINAL WHERE dedupe_key = {k:String}', { k: id + ':create' }))[0];
        if (cr && ['pending', 'sending', 'sent'].includes(cr.status)) return { __status: 409, error: 'a Jira issue for this alert is already ' + (cr.status === 'sent' ? 'created' : 'queued') };
      }
      const built = M.buildEvent(action, { user: req.user.name, role: req.user.role, derived, input: b });
      const row = await appendEvent(id, events, built);
      const out = { ok: true, seq: row.seq, action: row.action };
      try {
        if (action === 'jira_dispatch') {
          const now = row.ts;
          await ch.insert('jira_outbox', [{ dedupe_key: id + ':create', alert_id: id, kind: 'create', status: 'pending', attempts: 0, next_attempt_ts: now, last_error: '', http_status: 0, payload: '{}', created_ts: now, sent_ts: '1970-01-01 00:00:00.000', updated_ts: now }]);
          linkState = 'queued';
        } else linkState = await queueJira(id, built, row, derived);
      } catch (e) { out.jira_warning = 'the change is recorded, but queuing the Jira update failed (' + String(e.message).slice(0, 80) + '); it is not in Jira yet'; console.error(`[${req.id}] tracker jira queue: ${e.message}`); }
      out.jira = linkState;
      let assignee = derived.assignee; if (action === 'assign') assignee = (built.data || {}).assignee;
      try { await mirror(req, id, row, assignee); } catch (e) { out.mirror_warning = 'the older per-alert status was not updated'; }
      audit.log(req, 'tracker.' + action, id, [row.reason && 'reason=' + row.reason, action === 'assign' && 'assignee=' + (assignee || '(none)'), action === 'approve_close' && 'requested_by=' + (derived.pending_close || {}).by, row.note && 'note=' + row.note.slice(0, 120)].filter(Boolean).join(' '));
      out.state = M.derive([...events, row]).state;
      return out;
    });
  })));

  // handling times, counts and monthly totals: only from tracker records and history
  app.get('/tracker-report', ...h('read', guard(async (req) => {
    const q = req.query; const to = q.to && !isNaN(Date.parse(q.to)) ? new Date(q.to) : new Date();
    const from = q.from && !isNaN(Date.parse(q.from)) ? new Date(q.from) : new Date(to.getTime() - 365 * 86400000);
    const p = { ...slaParams(), t_from: ch.ts(from), t_to: ch.ts(to) };
    const T = (col) => `toYear(${col}) > 1970`;
    const stat = (name, col) => `countIf(${T(col)}) AS ${name}_n, quantileIf(0.5)(dateDiff('second', alert_ts, ${col}), ${T(col)}) AS ${name}_p50, quantileIf(0.9)(dateDiff('second', alert_ts, ${col}), ${T(col)}) AS ${name}_p90, avgIf(dateDiff('second', alert_ts, ${col}), ${T(col)}) AS ${name}_avg`;
    const [mGen, mEv, times, now_, byReason] = await Promise.all([
      ch.query(`SELECT formatDateTime(toStartOfMonth(alert_ts), '%Y-%m') AS month, count() AS generated, countIf(severity = 'critical') AS critical, countIf(severity = 'high') AS high FROM siem.alert_tracker FINAL
        WHERE alert_ts >= {t_from:DateTime64(3)} AND alert_ts <= {t_to:DateTime64(3)} GROUP BY month ORDER BY month`, p),
      ch.query(`SELECT formatDateTime(toStartOfMonth(ts), '%Y-%m') AS month, countIf(action = 'acknowledge') AS acknowledged, countIf(action = 'review') AS reviewed, countIf(action = 'action') AS actions, countIf(action = 'close') AS closed,
        countIf(action = 'reopen') AS reopened FROM siem.alert_tracker_events WHERE ts >= {t_from:DateTime64(3)} AND ts <= {t_to:DateTime64(3)} GROUP BY month ORDER BY month`, p),
      ch.query(`SELECT severity, count() AS closed, ${stat('ack', 'first_ack')}, ${stat('review', 'first_review')}, ${stat('action', 'first_action')}, ${stat('close', 'closed_ts')}
        FROM ${BASE} WHERE state = 'closed' AND closed_ts >= {t_from:DateTime64(3)} AND closed_ts <= {t_to:DateTime64(3)} GROUP BY severity`, p),
      ch.query(`SELECT state, severity, count() AS n, countIf(state != 'closed' AND due_at < now()) AS overdue FROM ${BASE} GROUP BY state, severity`, p),
      ch.query(`SELECT close_reason AS reason, count() AS n FROM ${BASE} WHERE state = 'closed' AND closed_ts >= {t_from:DateTime64(3)} AND closed_ts <= {t_to:DateTime64(3)} GROUP BY reason ORDER BY n DESC`, p),
    ]);
    const handling = times.map((r) => { const o = { severity: r.severity, closed: Number(r.closed) }; for (const k of ['ack', 'review', 'action', 'close']) o[k] = { n: Number(r[k + '_n']), median_s: num(r[k + '_p50']), p90_s: num(r[k + '_p90']), avg_s: num(r[k + '_avg']) }; return o; });
    const cur = { open: 0, closed: 0, overdue: 0, by_state: {}, by_severity_open: {} };
    for (const r of now_) { const n = Number(r.n); cur.by_state[r.state] = (cur.by_state[r.state] || 0) + n; if (r.state === 'closed') cur.closed += n; else { cur.open += n; cur.overdue += Number(r.overdue); cur.by_severity_open[r.severity] = (cur.by_severity_open[r.severity] || 0) + n; } }
    return { range: { from: p.t_from, to: p.t_to }, current: cur, monthly_generated: mGen.map((r) => ({ ...r, generated: Number(r.generated), critical: Number(r.critical), high: Number(r.high) })),
      monthly_handled: mEv.map((r) => ({ month: r.month, acknowledged: Number(r.acknowledged), reviewed: Number(r.reviewed), actions: Number(r.actions), closed: Number(r.closed), reopened: Number(r.reopened) })),
      handling_times: handling, closed_by_reason: byReason.map((r) => ({ reason: r.reason, n: Number(r.n) })),
      measures: 'Times are seconds from the alert\'s detection time to the FIRST acknowledgement, review and action, and to closure, for alerts closed in the range. Counts are from tracker records and history only; nothing is estimated.' };
  })));

  // integration health for operators
  app.get('/tracker-health', ...h('read', guard(async () => {
    const [st, ob, oldest, bad, tr, drift] = await Promise.all([
      ch.query("SELECT state, detail, last_success_ts, last_attempt_ts, consecutive_failures, paused_until, updated_ts, now64(3) AS now_ts FROM siem.jira_sync_state FINAL WHERE sync_key = 'jira'"),
      ch.query('SELECT status, count() AS n FROM siem.jira_outbox FINAL GROUP BY status'),
      ch.query("SELECT min(created_ts) AS t FROM siem.jira_outbox FINAL WHERE status IN ('pending', 'sending')"),
      ch.query("SELECT alert_id, dedupe_key, kind, status, attempts, last_error, http_status, updated_ts FROM siem.jira_outbox FINAL WHERE status IN ('dead', 'unsupported') ORDER BY updated_ts DESC LIMIT 25"),
      ch.query('SELECT count() AS n, max(created_ts) AS last_ts FROM siem.alert_tracker FINAL'),
      ch.query("SELECT count() AS n FROM siem.alert_jira FINAL WHERE jira_done = 1"),
    ]);
    const s = st[0] || null;
    let silent = null;
    if (s) { const age = (Date.parse(String(s.now_ts).replace(' ', 'T') + 'Z') - Date.parse(String(s.updated_ts).replace(' ', 'T') + 'Z')) / 60000; if (age > 15) silent = Math.round(age); }
    const by = {}; for (const r of ob) by[r.status] = Number(r.n);
    const oldestTs = M.nz(oldest[0] && oldest[0].t);
    return { sync: s ? { state: s.state, detail: s.detail, last_success_ts: M.nz(s.last_success_ts), last_attempt_ts: M.nz(s.last_attempt_ts), consecutive_failures: Number(s.consecutive_failures), paused_until: M.nz(s.paused_until), reported_ts: s.updated_ts } : null,
      worker_silent_minutes: silent, outbox: by, oldest_pending_ts: oldestTs, failures: bad, tracked_alerts: Number(tr[0].n), last_tracked_ts: M.nz(tr[0].last_ts), jira_done_flags: Number(drift[0].n),
      note: s ? (silent ? `The tracker worker has not reported for ${silent} minutes: treat the figures as stale.` : 'Figures are as the worker last recorded them.') : 'The tracker worker has not reported yet (TRACKER_ENABLED is false, or it has not started). Nothing here is synchronised.' };
  })));

  // integrity of the history of the newest alerts
  app.get('/tracker-verify', ...h('read', guard(async (req) => {
    const lim = Math.min(Math.max(parseInt(req.query.limit || '200', 10) || 200, 1), 500);
    const ids = (await ch.query('SELECT alert_id FROM siem.alert_tracker FINAL ORDER BY created_ts DESC LIMIT {n:UInt32}', { n: lim })).map((r) => r.alert_id);
    if (!ids.length) return { checked: 0, ok: 0, broken: [], unverifiable: 0 };
    const rows = await ch.query(`SELECT ${EV_COLS} FROM siem.alert_tracker_events WHERE alert_id IN {ids:Array(String)} ORDER BY alert_id, seq LIMIT 100000`, { ids });
    const by = {}; for (const r of rows) (by[r.alert_id] = by[r.alert_id] || []).push(r);
    const out = { checked: ids.length, ok: 0, unverifiable: 0, broken: [], keyed: !!KEY };
    for (const id of ids) { const v = M.verifyChain(by[id] || [], KEY); if (v.status === 'ok') out.ok++; else if (v.status === 'unverifiable') out.unverifiable++; else out.broken.push({ alert_id: id, status: v.status, problems: v.problems }); }
    return out;
  })));

  // give every dead or unsupported Jira operation a fresh set of attempts (the ai service sends them on its next pass)
  app.post('/tracker-outbox/requeue', ...h('jira_admin', guard(async (req) => {
    const rows = await ch.query("SELECT dedupe_key, alert_id, kind, status, attempts, next_attempt_ts, last_error, http_status, payload, created_ts, sent_ts, updated_ts FROM siem.jira_outbox FINAL WHERE status IN ('dead', 'unsupported')");
    const now = Date.now();
    const out = rows.map((r, i) => ({ ...r, status: 'pending', attempts: 0, last_error: 're-queued by ' + req.user.name, next_attempt_ts: ch.ts(new Date(now)), updated_ts: ch.ts(new Date(Math.max(now, Date.parse(String(r.updated_ts).replace(' ', 'T') + 'Z') + 1) + i)) }));
    if (out.length) await ch.insert('jira_outbox', out);
    audit.log(req, 'tracker.requeue', 'jira_outbox', `${out.length} operation(s)`);
    return { ok: true, requeued: out.length };
  })));
};

module.exports._pure = { STATE, BASE, jiraView, withLock };
