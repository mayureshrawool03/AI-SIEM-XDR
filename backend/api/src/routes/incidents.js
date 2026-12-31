'use strict';
// Incidents (docs/incidents.md): related alerts from every source grouped by the correlation engine in the ai service.
//  * Incidents, members and analyses are WRITTEN by the engine (siem_ai). This file only reads them.
//  * This file's only write is the analyst's action (review, correct, dismiss, escalate, resolve, reopen, note, feedback) into the append-only siem.incident_actions.
//    Nothing is ever updated or deleted, so every decision stays in the audit trail, and the system's own assessment is never overwritten: a correction is shown BESIDE it.
//  * Nothing here acts on any system. Recommended steps are advice; "response performed" is shown only from a record an analyst entered.
const crypto = require('crypto');
const ch = require('../ch');
const audit = require('../audit');
const { where } = require('../filters');

const J = (v, d) => { try { return v ? JSON.parse(v) : d; } catch { return d; } };
const SEV = ['low', 'medium', 'high', 'critical'];
const CONF = ['low', 'medium', 'high'];
const OPEN = ['new', 'investigating', 'escalated'];
const STATUSES = ['new', 'investigating', 'escalated', 'dismissed', 'resolved'];
const DISMISS = ['false_positive', 'benign', 'duplicate', 'accepted_risk'];
const FEEDBACK = ['useful', 'not_useful', 'wrong'];
const STAGES = ['reconnaissance', 'resource-development', 'initial-access', 'execution', 'persistence', 'privilege-escalation', 'defense-evasion', 'stealth', 'defense-impairment', 'credential-access', 'discovery', 'lateral-movement', 'collection', 'command-and-control', 'exfiltration', 'impact'];
// what each action does to the status ('' = leaves it alone) and what it needs
const ACTIONS = {
  review: { status: 'investigating', perm: 'triage', note: false },
  escalate: { status: 'escalated', perm: 'triage', note: true },
  dismiss: { status: 'dismissed', perm: 'triage', note: true, reason: DISMISS },
  resolve: { status: 'resolved', perm: 'triage', note: true },
  reopen: { status: 'investigating', perm: 'triage', note: false },
  correct: { status: '', perm: 'triage', note: true },
  note: { status: '', perm: 'triage', note: true },
  feedback: { status: '', perm: 'feedback', note: false, reason: FEEDBACK },
  // ownership: appended to the same audit trail; the current owner / due date is the newest 'assign' / 'set_due' action (an empty value clears it)
  assign: { status: '', perm: 'triage', note: false },
  set_due: { status: '', perm: 'triage', note: false },
  // investigation workflow (docs/incident-investigation.md): an acknowledgement, and the ANALYST's conclusion. A conclusion is a statement by a person, recorded with who, when and the evidence it was made against; it is never produced by the system or the model, and it changes no severity, risk or status by itself.
  acknowledge: { status: '', perm: 'triage', note: false },
  conclude: { status: '', perm: 'triage', note: true },
};
const CONCLUSIONS = ['suspicious', 'benign', 'attack_confirmed', 'false_positive', 'undetermined'];
const ATTACK_NOTE_MIN = 15;
const LABEL = 'The title, severity, confidence, timeline, entities and evidence are DETERMINISTIC: computed from stored alerts by fixed rules. The "AI analysis" section, when present, is a '
  + 'language-model assessment: advisory, validated against the evidence, and never able to change the assessment or act on any system. Recommended steps are suggestions for an authorised analyst.';

// current status = the newest status-changing action; 'new' when none
const STATUS = `(SELECT incident_id, argMax(new_status, ts) AS a_status, max(ts) AS a_ts FROM siem.incident_actions WHERE new_status != '' GROUP BY incident_id)`;
const LASTACT = `(SELECT incident_id, max(ts) AS l_ts, count() AS l_n FROM siem.incident_actions GROUP BY incident_id)`;
const assignees = require('../assignees');
// current owner and due date: the newest 'assign' / 'set_due' action per incident (ISO text; '' = none)
const OWN = `(SELECT incident_id, argMaxIf(JSONExtractString(data, 'assignee'), ts, action = 'assign') AS assignee, argMaxIf(JSONExtractString(data, 'due_ts'), ts, action = 'set_due') AS due_raw FROM siem.incident_actions WHERE action IN ('assign', 'set_due') GROUP BY incident_id)`;
const OVERDUE = "(o.due_raw != '' AND parseDateTimeBestEffortOrZero(o.due_raw, 'UTC') < now())";
const NAME = /^[A-Za-z0-9._@-]{1,64}$/;
const isOverdue = (due, status) => !!due && OPEN.includes(status) && Date.parse(due) < Date.now();
/** Current owner and due date from the action trail (newest 'assign' / 'set_due' wins). */
function ownerOf(actions, status) {
  const o = { assignee: '', assigned_by: null, assigned_ts: null, due_ts: '', due_set_by: null, due_set_ts: null };
  for (const x of actions) {
    if (x.action === 'assign') { o.assignee = (x.data && x.data.assignee) || ''; o.assigned_by = x.user; o.assigned_ts = x.ts; }
    if (x.action === 'set_due') { o.due_ts = (x.data && x.data.due_ts) || ''; o.due_set_by = x.user; o.due_set_ts = x.ts; }
  }
  return { ...o, overdue: isOverdue(o.due_ts, status) };
}
const tableMsg = 'incidents are not set up yet: apply migration 009 (db/clickhouse/migrations/009_incidents.sql) and its grants';

module.exports = (app, h) => {
  const guard = (fn) => async (req, res) => {
    try { return await fn(req, res); } catch (e) {
      if (/UNKNOWN_TABLE|doesn't exist|does not exist/i.test(String(e.message))) return { __status: 503, error: tableMsg };
      throw e;
    }
  };

  app.get('/incidents', ...h('read', guard(async (req) => {
    const w = where(req, { ts: 'i.last_ts', synthetic: 'i.synthetic' });
    const c = [w.sql, "i.merged_into = ''"]; const p = { ...w.params };
    const st = String(req.query.status || 'open');
    if (st === 'open') { p.open = OPEN; c.push("if(s.a_status = '', 'new', s.a_status) IN {open:Array(String)}"); }
    else if (STATUSES.includes(st)) { p.st = st; c.push("if(s.a_status = '', 'new', s.a_status) = {st:String}"); }
    const sev = String(req.query.severity || '').split(',').filter((x) => SEV.includes(x)); if (sev.length) { p.sev = sev; c.push('i.severity IN {sev:Array(String)}'); }
    if (CONF.includes(String(req.query.confidence || ''))) { p.conf = req.query.confidence; c.push('i.confidence = {conf:String}'); }
    if (req.query.alerted === '1') c.push("i.alert_state != 'none'");
    const asg = String(req.query.assignee || '');
    if (asg === 'me') { p.me = req.user.name; c.push('o.assignee = {me:String}'); } else if (asg === 'none') c.push("o.assignee = ''"); else if (asg && NAME.test(asg)) { p.asg = asg; c.push('o.assignee = {asg:String}'); }
    if (req.query.overdue === '1') { p.open_o = OPEN; c.push(OVERDUE + " AND if(s.a_status = '', 'new', s.a_status) IN {open_o:Array(String)}"); }
    if (req.query.q) { p.q = String(req.query.q).slice(0, 120); c.push('(positionCaseInsensitive(i.title, {q:String}) > 0 OR positionCaseInsensitive(i.detail, {q:String}) > 0)'); }
    const lim = Math.min(Math.max(parseInt(req.query.limit || '25', 10) || 25, 1), 100); const off = Math.max(parseInt(req.query.offset || '0', 10) || 0, 0);
    const order = req.query.sort === 'updated' ? 'i.last_ts DESC' : req.query.sort === 'severity' ? "indexOf(['low','medium','high','critical'], i.severity) DESC, priority DESC" : req.query.sort === 'due' ? "o.due_raw = '' ASC, o.due_raw ASC, priority DESC" : 'priority DESC, i.last_ts DESC';
    const from = `FROM siem.incidents AS i FINAL LEFT JOIN ${STATUS} AS s ON s.incident_id = i.incident_id LEFT JOIN ${LASTACT} AS la ON la.incident_id = i.incident_id LEFT JOIN ${OWN} AS o ON o.incident_id = i.incident_id WHERE ${c.join(' AND ')}`;
    const [rows, tot, fac, own] = await Promise.all([
      ch.query(`SELECT i.incident_id AS incident_id, i.title AS title, i.severity AS severity, i.risk_score AS risk_score, i.confidence AS confidence, i.confidence_score AS confidence_score,
          i.stage AS stage, i.alert_count AS alert_count, i.first_ts AS first_ts, i.last_ts AS last_ts, i.alert_state AS alert_state, i.alert_ts AS alert_ts, i.alert_updates AS alert_updates,
          i.synthetic AS synthetic, JSONExtractUInt(i.detail, 'priority') AS priority, JSONExtract(i.detail, 'categories', 'Array(String)') AS categories,
          arrayMap(x -> JSONExtractString(x, 'hostname'), JSONExtractArrayRaw(i.detail, 'entities', 'hosts')) AS hosts, JSONExtract(i.detail, 'entities', 'users', 'Array(String)') AS users,
          JSONExtract(i.detail, 'entities', 'src_ips', 'Array(String)') AS src_ips, JSONExtract(i.detail, 'detections', 'Array(String)') AS detections,
          if(s.a_status = '', 'new', s.a_status) AS status, la.l_ts AS last_action_ts, la.l_n AS actions, o.assignee AS assignee, o.due_raw AS due_ts,
          JSONExtractString(i.detail, 'criticality') AS criticality
        ${from} ORDER BY ${order} LIMIT {lim:UInt32} OFFSET {off:UInt32}`, { ...p, lim, off }),
      ch.query(`SELECT count() AS n ${from}`, p),
      ch.query(`SELECT if(s.a_status = '', 'new', s.a_status) AS st, i.severity AS sev, count() AS n FROM siem.incidents AS i FINAL LEFT JOIN ${STATUS} AS s ON s.incident_id = i.incident_id
        WHERE i.merged_into = '' AND i.last_ts >= {t_from:DateTime64(3)} AND i.last_ts <= {t_to:DateTime64(3)} GROUP BY st, sev`, w.params),
      ch.query(`SELECT countIf(o.assignee = '') AS unassigned, countIf(${OVERDUE}) AS overdue FROM siem.incidents AS i FINAL LEFT JOIN ${STATUS} AS s ON s.incident_id = i.incident_id LEFT JOIN ${OWN} AS o ON o.incident_id = i.incident_id
        WHERE i.merged_into = '' AND if(s.a_status = '', 'new', s.a_status) IN {open_f:Array(String)} AND i.last_ts >= {t_from:DateTime64(3)} AND i.last_ts <= {t_to:DateTime64(3)}`, { ...w.params, open_f: OPEN }),
    ]);
    const open = {}; let alerted = 0;
    for (const f of fac) { if (OPEN.includes(f.st)) open[f.sev] = (open[f.sev] || 0) + Number(f.n); }
    alerted = rows.filter((r) => r.alert_state !== 'none' && OPEN.includes(r.status)).length;
    for (const r of rows) r.overdue = isOverdue(r.due_ts, r.status);
    return { label: LABEL, total: Number(tot[0].n), limit: lim, offset: off, facets: { unassigned_open: Number((own[0] || {}).unassigned || 0), overdue_open: Number((own[0] || {}).overdue || 0), open_by_severity: open, by_status: fac.reduce((m, f) => { m[f.st] = (m[f.st] || 0) + Number(f.n); return m; }, {}), alerted_on_page: alerted },
      rows };
  }), { csv: { name: 'incidents', pageSize: 100, columns: ['incident_id', 'title', 'severity', 'risk_score', 'confidence', 'stage', 'status', 'assignee', 'due_ts', 'overdue', 'alert_count', 'first_ts', 'last_ts', 'hosts', 'users', 'src_ips', 'detections', 'categories', 'criticality', 'priority', 'synthetic'] } }));

  // who an incident can be assigned to (names and roles only)
  app.get('/incidents-assignees', ...h('read', async () => ({ assignees: assignees.list() })));

  app.get('/incidents/:id', ...h('read', guard(async (req) => {
    const id = String(req.params.id).slice(0, 40);
    const r = (await ch.query(`SELECT i.*, if(s.a_status = '', 'new', s.a_status) AS status, s.a_ts AS status_ts FROM siem.incidents AS i FINAL LEFT JOIN ${STATUS} AS s ON s.incident_id = i.incident_id WHERE i.incident_id = {id:String}`, { id }))[0];
    if (!r) return { __status: 404, error: 'no such incident' };
    if (r.merged_into) return { __status: 404, merged_into: r.merged_into, error: 'this incident was merged into ' + r.merged_into };
    const [members, an, hist, acts] = await Promise.all([
      ch.query('SELECT alert_id, ts, rule_id, level, source, categories, asset_id, hostname, user, src_ip, dst_ip, description, mitre_ids, event_ids FROM siem.incident_members FINAL WHERE incident_id = {id:String} ORDER BY ts LIMIT 200', { id }),
      ch.query('SELECT analysis_id, analysis_ts, status, model, prompt_version, schema_version, evidence_hash, evidence_refs, result, validation, duration_ms, error FROM siem.incident_analyses WHERE incident_id = {id:String} ORDER BY analysis_ts DESC LIMIT 1', { id }),
      ch.query('SELECT analysis_ts, status, model FROM siem.incident_analyses WHERE incident_id = {id:String} ORDER BY analysis_ts DESC LIMIT 10', { id }),
      ch.query('SELECT action_id, ts, user, role, action, new_status, reason, note, data FROM siem.incident_actions WHERE incident_id = {id:String} ORDER BY ts', { id }),
    ]);
    const detail = J(r.detail, {});
    const a = an[0] ? { ...an[0], result: J(an[0].result, null), validation: J(an[0].validation, {}), evidence_refs: J(an[0].evidence_refs, {}), stale: an[0].evidence_hash !== r.evidence_hash } : null;
    const actions = acts.map((x) => ({ ...x, data: J(x.data, {}) }));
    // analyst corrections: the newest value of each corrected field, shown BESIDE the system assessment (which is never overwritten)
    const corrections = {};
    for (const x of actions) if (x.action === 'correct') for (const k of ['title', 'severity', 'confidence', 'stage']) if (x.data && x.data[k] !== undefined) corrections[k] = { value: x.data[k], by: x.user, ts: x.ts, reason: x.note };
    const { detail: _d, ...inc } = r;
    // response actions tied to this incident: requested FROM it (incident_id, migration 019) or raised on one of its member alerts (alert_id). Nothing here executes anything.
    const RA = 'action_id, created_ts, updated_ts, action, target, impact, status, requested_by, reason, decided_by, outcome_note, alert_id';
    let responseActions = [], responseNote = null;
    try {
      responseActions = await ch.query(`SELECT ${RA}, incident_id FROM siem.response_actions FINAL WHERE incident_id = {id:String} OR alert_id IN (SELECT alert_id FROM siem.incident_members FINAL WHERE incident_id = {id:String}) ORDER BY updated_ts DESC LIMIT 50`, { id });
    } catch (e) {
      if (!/incident_id/i.test(String(e.message))) throw e;
      responseNote = 'Links created from an incident need migration 019 (db/clickhouse/migrations/019_incident_response_link.sql); actions raised on this incident\'s alerts are still listed.';
      responseActions = await ch.query(`SELECT ${RA} FROM siem.response_actions FINAL WHERE alert_id IN (SELECT alert_id FROM siem.incident_members FINAL WHERE incident_id = {id:String}) ORDER BY updated_ts DESC LIMIT 50`, { id });
    }
    responseActions = responseActions.map((x) => ({ ...x, link: x.incident_id === id ? 'incident' : 'alert' }));
    audit.log(req, 'incident.view', id);
    return { label: LABEL, incident: inc, detail, members, analysis: a, analysis_history: hist, actions, corrections, owner: ownerOf(actions, r.status), response_actions: responseActions, response_note: responseNote, last_action_ts: actions.length ? actions[actions.length - 1].ts : null,
      new_evidence_since_last_action: actions.length ? r.last_ts > actions[actions.length - 1].ts : false,
      versions: { engine: detail.engine || null, analysis_prompt: a ? a.prompt_version : null, analysis_model: a ? a.model : null } };
  })));

  app.post('/incidents/:id/actions', ...h('read', guard(async (req) => {
    const b = req.body || {}; const id = String(req.params.id).slice(0, 40); const act = String(b.action || '');
    const def = ACTIONS[act];
    if (!def) return { __status: 400, error: 'action must be one of ' + Object.keys(ACTIONS).join(', ') };
    if (!require('../auth').can(req.user.role, def.perm)) return { __status: 403, error: `requires permission '${def.perm}'` };
    const note = String(b.note || '').trim().slice(0, 1000);
    if (def.note && note.length < 5) return { __status: 400, error: 'a note of at least 5 characters is required for this action' };
    const reason = String(b.reason || '');
    if (def.reason && !def.reason.includes(reason)) return { __status: 400, error: 'reason must be one of ' + def.reason.join(', ') };
    let data = {};
    if (act === 'correct') {
      const d = b.data || {};
      if (d.severity !== undefined && !SEV.includes(d.severity)) return { __status: 400, error: 'severity must be one of ' + SEV.join(', ') };
      if (d.confidence !== undefined && !CONF.includes(d.confidence)) return { __status: 400, error: 'confidence must be one of ' + CONF.join(', ') };
      if (d.stage !== undefined && d.stage !== '' && !STAGES.includes(d.stage)) return { __status: 400, error: 'stage must be an ATT&CK tactic: ' + STAGES.join(', ') };
      if (d.title !== undefined && (typeof d.title !== 'string' || !d.title.trim() || d.title.length > 160)) return { __status: 400, error: 'title must be 1-160 characters' };
      for (const k of ['title', 'severity', 'confidence', 'stage']) if (d[k] !== undefined) data[k] = typeof d[k] === 'string' ? d[k].trim() : d[k];
      if (!Object.keys(data).length) return { __status: 400, error: 'correct needs at least one of title, severity, confidence, stage' };
    } else if (act === 'conclude') {
      const c = String((b.data || {}).conclusion || '');
      if (!CONCLUSIONS.includes(c)) return { __status: 400, error: 'data.conclusion must be one of ' + CONCLUSIONS.join(', ') };
      if (c === 'attack_confirmed') {
        if (b.confirm !== true) return { __status: 400, error: 'confirming an attack is a recorded conclusion by you, not a system finding: send confirm: true to record it' };
        if (note.length < ATTACK_NOTE_MIN) return { __status: 400, error: `explain what confirms the attack (at least ${ATTACK_NOTE_MIN} characters): this is your conclusion and is kept in the audit trail` };
      }
      data = { conclusion: c };
    } else if (act === 'assign') {
      const who = String((b.data || {}).assignee === undefined ? '' : (b.data || {}).assignee).trim();
      if (who && !assignees.assignable().has(who)) return { __status: 400, error: 'assignee must be an enabled console account with the analyst role or higher (or empty to unassign)' };
      data = { assignee: who };
    } else if (act === 'set_due') {
      const raw = String((b.data || {}).due_ts === undefined ? '' : (b.data || {}).due_ts).trim();
      if (raw) {
        const ms = Date.parse(raw);
        if (!Number.isFinite(ms)) return { __status: 400, error: 'due_ts must be a date and time (ISO 8601), or empty to clear it' };
        if (ms < Date.now() - 86400000) return { __status: 400, error: 'the due date cannot be more than a day in the past' };
        if (ms > Date.now() + 366 * 86400000) return { __status: 400, error: 'the due date cannot be more than a year ahead' };
        data = { due_ts: new Date(ms).toISOString() };
      } else data = { due_ts: '' };
    } else if (act === 'feedback') {
      const part = String((b.data || {}).part || 'analysis');
      if (!['analysis', 'severity', 'grouping', 'recommendations'].includes(part)) return { __status: 400, error: 'data.part must be analysis, severity, grouping or recommendations' };
      data = { part };
    }
    const cur = (await ch.query(`SELECT i.merged_into AS merged_into, i.evidence_hash AS evidence_hash, i.alert_count AS alert_count, toString(i.last_ts) AS last_ts, i.severity AS severity, i.risk_score AS risk_score, i.confidence AS confidence, if(s.a_status = '', 'new', s.a_status) AS status FROM siem.incidents AS i FINAL LEFT JOIN ${STATUS} AS s ON s.incident_id = i.incident_id WHERE i.incident_id = {id:String}`, { id }))[0];
    if (!cur) return { __status: 404, error: 'no such incident' };
    if (cur.merged_into) return { __status: 409, error: 'this incident was merged into ' + cur.merged_into };
    if (act === 'reopen' && !['dismissed', 'resolved'].includes(cur.status)) return { __status: 409, error: 'only a dismissed or resolved incident can be reopened' };
    if ((act === 'assign' || act === 'set_due') && ['dismissed', 'resolved'].includes(cur.status)) return { __status: 409, error: 'this incident is ' + cur.status + '; reopen it before changing its owner or due date' };
    if (act === 'review' && cur.status !== 'new') return { __status: 409, error: 'this incident is already ' + cur.status };
    // what the evidence looked like when this was decided, kept with the decision: the original is never overwritten, and a later change in the evidence can be seen beside an old conclusion
    if (def.status || ['conclude', 'acknowledge'].includes(act)) data = { ...data, snapshot: { evidence_hash: cur.evidence_hash, alert_count: Number(cur.alert_count), last_ts: cur.last_ts, severity: cur.severity, risk_score: Number(cur.risk_score), confidence: cur.confidence } };
    const row = { action_id: 'ia-' + crypto.randomBytes(6).toString('hex'), incident_id: id, ts: ch.ts(new Date()), user: req.user.name, role: req.user.role, action: act, new_status: def.status, reason, note, data: JSON.stringify(data) };
    await ch.insert('incident_actions', [row]);
    audit.log(req, 'incident.' + act, id, [def.status && 'status=' + def.status, reason && 'reason=' + reason, act === 'assign' && 'assignee=' + (data.assignee || '(none)'), act === 'set_due' && 'due=' + (data.due_ts || '(none)'), act === 'conclude' && 'conclusion=' + data.conclusion, note && 'note=' + note.slice(0, 120)].filter(Boolean).join(' '));
    return { ok: true, action_id: row.action_id, status: def.status || cur.status, previous_status: cur.status };
  })));
};

module.exports._pure = { ownerOf, isOverdue, OWN, OVERDUE };
