'use strict';
const crypto = require('crypto');
const ch = require('../ch');
const { where, page, bandExpr, timeRange } = require('../filters');
const audit = require('../audit');
const fmt = require('../eventfmt');
const owasp = require('../owasp/model');

const EV_COLS = 'event_id, ts, family, asset_id, hostname, severity, rule_id, rule_description, user, src_ip, dst_ip, process, location, decoder, message, synthetic, mitre_tactics';
const STATUSES = ['new', 'investigating', 'escalated', 'false_positive', 'resolved'];

const ALERT_SELECT = `SELECT a.alert_id AS alert_id, a.ts AS ts, a.rule_id AS rule_id, a.level AS level, a.description AS description,
  a.groups AS groups, a.compliance AS compliance, a.mitre_ids AS mitre_ids, a.mitre_tactics AS mitre_tactics, a.asset_id AS asset_id,
  a.hostname AS hostname, a.user AS user, a.src_ip AS src_ip, a.dst_ip AS dst_ip, a.process AS process, a.location AS location,
  a.source AS source, a.synthetic AS synthetic, a.event_ids AS event_ids, coalesce(nullIf(s.status, ''), 'new') AS status, s.assignee AS assignee, s.note AS note
  FROM siem.alerts AS a LEFT JOIN (SELECT alert_id, argMax(status, updated_ts) AS status, argMax(assignee, updated_ts) AS assignee,
  argMax(note, updated_ts) AS note FROM siem.alert_status GROUP BY alert_id) AS s ON a.alert_id = s.alert_id`;

module.exports = (app, h) => {
  const spec = { ts: 'ts', asset: 'asset_id', sev: 'level', q: ['description', 'full_log', 'rule_id'], user: 'user', src: 'src_ip', rule: 'rule_id', synthetic: 'synthetic' };
  const evSpec = { ts: 'ts', asset: 'asset_id', sev: 'severity', q: ['message', 'rule_description', 'raw', 'data', 'user', 'process', 'src_ip', 'dst_ip', 'hostname'], user: 'user', src: 'src_ip', rule: 'rule_id', family: 'family', synthetic: 'synthetic' };

  async function series(table, tsCol, sevCol, req) {
    const w = where(req, table === 'events' ? evSpec : spec);
    const t = w.time;
    const extra = ['asset', 'severity', 'q', 'user', 'src', 'rule', 'family'].some((k) => req.query[k]) || req.query.demo === 'hide' || req.query.demo === 'only';
    if (t.bucket >= 3600 && !extra) {
      const roll = table === 'events' ? 'events_hourly' : 'alerts_hourly';
      return ch.query(`SELECT toStartOfInterval(hour, INTERVAL {b:UInt32} SECOND) AS t, band, sum(n) AS n FROM siem.${roll}
        WHERE hour >= toStartOfHour(toDateTime({t_from:DateTime64(3)})) AND hour <= {t_to:DateTime64(3)} GROUP BY t, band ORDER BY t`, { ...w.params, b: t.bucket });
    }
    return ch.query(`SELECT toStartOfInterval(${tsCol}, INTERVAL {b:UInt32} SECOND) AS t, ${bandExpr(sevCol)} AS band, count() AS n
      FROM siem.${table} WHERE ${w.sql} GROUP BY t, band ORDER BY t`, { ...w.params, b: t.bucket });
  }

  app.get('/dashboards/security-events', ...h('read', async (req) => {
    const w = where(req, spec);
    const top = (expr, extraCond = '') => ch.query(`SELECT ${expr} AS k, count() AS n FROM siem.alerts WHERE ${w.sql} ${extraCond} GROUP BY k ORDER BY n DESC LIMIT 10`, w.params);
    const [events, alerts, rules, tactics, assets, users, srcs, kpi] = await Promise.all([
      series('events', 'ts', 'severity', req), series('alerts', 'ts', 'level', req),
      ch.query(`SELECT rule_id AS k, any(description) AS label, max(level) AS lvl, count() AS n FROM siem.alerts WHERE ${w.sql} GROUP BY k ORDER BY n DESC LIMIT 10`, w.params),
      ch.query(`SELECT arrayJoin(mitre_tactics) AS k, count() AS n FROM siem.alerts WHERE ${w.sql} GROUP BY k ORDER BY n DESC LIMIT 14`, w.params),
      ch.query(`SELECT asset_id AS k, any(hostname) AS label, count() AS n, max(level) AS lvl FROM siem.alerts WHERE ${w.sql} GROUP BY k ORDER BY n DESC LIMIT 10`, w.params),
      top('user', "AND user != ''"), top('src_ip', "AND src_ip != ''"),
      ch.query(`SELECT count() AS alerts, countIf(level >= 13) AS critical, countIf(level >= 10 AND level < 13) AS high, uniqExact(asset_id) AS assets,
        (SELECT count() FROM siem.events WHERE ${where(req, evSpec).sql}) AS events FROM siem.alerts WHERE ${w.sql}`, { ...w.params, ...where(req, evSpec).params }),
    ]);
    // `lvl` (not `level`): an alias named like the filtered column makes ClickHouse reject the WHERE when a severity filter is set
    const lv = (r) => ({ ...r, level: Number(r.lvl) });
    return { range: w.time, kpis: kpi[0] || {}, events, alerts, rules: rules.map(lv), tactics, assets: assets.map(lv), users, srcs };
  }));

  app.get('/alerts', ...h('read', async (req) => {
    const w = where(req, spec); const p = page(req, ['ts', 'level', 'rule_id', 'asset_id', 'status'], 'ts');
    const conds = [w.sql]; const params = { ...w.params };
    if (req.query.tactic) { params.f_tactic = String(req.query.tactic).slice(0, 60); conds.push('has(mitre_tactics, {f_tactic:String})'); }
    if (req.query.status && STATUSES.includes(req.query.status)) { params.f_status = req.query.status; }
    const inner = `${ALERT_SELECT} WHERE ${conds.join(' AND ').replace(/\b(ts|level|asset_id|rule_id|user|src_ip|description|full_log|synthetic|mitre_tactics)\b/g, 'a.$1')}`;
    const sc = [];
    if (params.f_status) sc.push('status = {f_status:String}');
    if (req.query.assignee === 'none') sc.push("assignee = ''");
    else if (req.query.assignee === 'me') { params.f_me = req.user.name; sc.push('assignee = {f_me:String}'); }
    const stCond = sc.length ? 'WHERE ' + sc.join(' AND ') : '';
    const rows = await ch.query(`SELECT * FROM (${inner}) ${stCond} ORDER BY ${p.order} LIMIT {lim:UInt32} OFFSET {off:UInt32}`, { ...params, lim: p.limit, off: p.offset });
    const total = await ch.query(`SELECT count() AS n FROM (${inner}) ${stCond}`, params);
    return { rows, total: Number(total[0].n), limit: p.limit, offset: p.offset };
  }, { csv: { name: 'alerts', pageSize: 200, columns: ['alert_id', 'ts', 'rule_id', 'level', 'description', 'hostname', 'asset_id', 'user', 'src_ip', 'dst_ip', 'process', 'status', 'assignee', 'groups', 'mitre_tactics', 'mitre_ids', 'source', 'event_ids', 'synthetic'] } }));

  app.get('/alerts/:id', ...h('read', async (req) => {
    const id = req.params.id;
    const a = (await ch.query(`${ALERT_SELECT} WHERE a.alert_id = {id:String} LIMIT 1`, { id }))[0];
    if (!a) return { __status: 404, error: 'alert not found' };
    const full = (await ch.query('SELECT full_log, context FROM siem.alerts WHERE alert_id = {id:String} LIMIT 1', { id }))[0] || {};
    const [events, related, sameSrc, iocs, history, ai, inv] = await Promise.all([
      ch.query(`SELECT ${EV_COLS}, raw, data FROM siem.events WHERE event_id IN {ids:Array(String)} AND ts BETWEEN {a:DateTime64(3)} - INTERVAL 1 DAY AND {a:DateTime64(3)} + INTERVAL 1 DAY LIMIT 50`, { ids: a.event_ids, a: a.ts }),
      ch.query(`SELECT alert_id, ts, rule_id, level, description, user, src_ip FROM siem.alerts WHERE asset_id = {as:String} AND alert_id != {id:String}
        AND ts BETWEEN {a:DateTime64(3)} - INTERVAL 1 HOUR AND {a:DateTime64(3)} + INTERVAL 1 HOUR ORDER BY ts LIMIT 30`, { as: a.asset_id, id, a: a.ts }),
      a.src_ip ? ch.query(`SELECT alert_id, ts, rule_id, level, description, asset_id, hostname FROM siem.alerts WHERE src_ip = {ip:String} AND alert_id != {id:String}
        AND asset_id != {as:String} AND ts BETWEEN {a:DateTime64(3)} - INTERVAL 1 DAY AND {a:DateTime64(3)} + INTERVAL 1 DAY ORDER BY ts LIMIT 20`, { ip: a.src_ip, id, as: a.asset_id, a: a.ts }) : [],
      ch.query('SELECT ioc_type, ioc_value, feed, confidence, tags FROM siem.ioc_matches WHERE event_id IN {ids:Array(String)} LIMIT 20', { ids: a.event_ids }),
      ch.query('SELECT status, assignee, note, updated_by, updated_ts FROM siem.alert_status WHERE alert_id = {id:String} ORDER BY updated_ts DESC LIMIT 20', { id }),
      ch.query(`SELECT analysis_id, ts, kind, status, model, model_digest, summary, structured, confidence, uncertainty, cited_event_ids, redactions
        FROM siem.ai_analyses WHERE subject_type = 'alert' AND subject_id = {id:String} ORDER BY ts DESC LIMIT 5`, { id }),
      ch.query('SELECT investigation_id, title, status FROM siem.investigations FINAL WHERE has(alert_ids, {id:String}) LIMIT 10', { id }),
    ]);
    return { alert: a, owasp: owasp.forAlert(a), full_log: full.full_log, context: safeJson(full.context), events: events.map((x) => ({ ...x, readable: fmt.formatEvent(x) })), related, sameSrc, iocs, history, ai, investigations: inv };
  }));

  app.post('/alerts/:id/status', ...h('triage', async (req) => {
    const b = req.body || {};
    if (!STATUSES.includes(b.status)) return { __status: 400, error: 'invalid status' };
    const ex = await ch.query('SELECT count() AS n FROM siem.alerts WHERE alert_id = {id:String}', { id: req.params.id });
    if (!Number(ex[0].n)) return { __status: 404, error: 'alert not found' };
    // an alert in the alert tracker (docs/alert-tracker.md) is handled there: its closure needs a reason and its history is hash-chained. This older endpoint would bypass both.
    let tracked = [];
    try { tracked = await ch.query('SELECT count() AS n FROM siem.alert_tracker WHERE alert_id = {id:String}', { id: req.params.id }); } catch (e) { if (!/UNKNOWN_TABLE|doesn't exist|does not exist/i.test(String(e.message))) throw e; }      // migration 036 not applied: unchanged behaviour
    if (tracked.length && Number(tracked[0].n)) return { __status: 409, error: 'this alert is in the alert tracker: change its status there (#/tracker)' };
    let assignee = b.assignee;
    if (assignee === undefined) { const cur = await ch.query('SELECT argMax(assignee, updated_ts) AS a FROM siem.alert_status WHERE alert_id = {id:String}', { id: req.params.id }); assignee = cur[0] ? cur[0].a : ''; } // keep owner on status-only changes
    await ch.insert('alert_status', [{ alert_id: req.params.id, status: b.status, assignee: String(assignee || '').slice(0, 80), note: String(b.note || '').slice(0, 1000),
      updated_by: req.user.name, updated_ts: ch.ts(new Date()) }]);
    audit.log(req, 'alert.status', req.params.id, b.status);
    return { ok: true };
  }));

  app.get('/events', ...h('read', async (req) => {
    const w = where(req, evSpec); const p = page(req, ['ts', 'severity', 'asset_id', 'family'], 'ts');
    const [rows, total] = await Promise.all([
      ch.query(`SELECT ${EV_COLS}, ${fmt.pageKeys('events')} FROM siem.events WHERE ${w.sql} ORDER BY ${p.order} LIMIT {lim:UInt32} OFFSET {off:UInt32}`, { ...w.params, lim: p.limit, off: p.offset }),
      ch.query(`SELECT count() AS n FROM siem.events WHERE ${w.sql}`, w.params),
    ]);
    return { rows: await fmt.readablePage(ch, rows, { index: 'events', table: 'siem.events', idColumn: 'event_id', rowId: 'event_id' }), total: Number(total[0].n), limit: p.limit, offset: p.offset, as_of: w.time.to };
  }));

  app.get('/events/:id', ...h('read', async (req) => {
    const e = (await ch.query('SELECT * FROM siem.events WHERE event_id = {id:String} LIMIT 1', { id: req.params.id }))[0];
    if (!e) return { __status: 404, error: 'event not found' };
    const [alerts, near] = await Promise.all([
      ch.query('SELECT alert_id, rule_id, level, description FROM siem.alerts WHERE has(event_ids, {id:String}) AND ts BETWEEN {a:DateTime64(3)} - INTERVAL 1 DAY AND {a:DateTime64(3)} + INTERVAL 1 DAY LIMIT 10', { id: e.event_id, a: e.ts }),
      ch.query(`SELECT ${EV_COLS}, ${fmt.helperSelect('events')} FROM siem.events WHERE asset_id = {as:String} AND event_id != {id:String} AND ts BETWEEN {a:DateTime64(3)} - INTERVAL 5 MINUTE AND {a:DateTime64(3)} + INTERVAL 5 MINUTE ORDER BY ts LIMIT 25`, { as: e.asset_id, id: e.event_id, a: e.ts }),
    ]);
    const readable = fmt.readableDoc(e, 'events');
    // data is parsed for convenience; when it is not valid JSON (for example cut off at its size limit) the stored TEXT is returned instead of losing it
    const parsed = safeJson(e.data); const data_status = !e.data || e.data === '{}' ? 'empty' : parsed !== null && typeof parsed === 'object' ? 'json' : 'text';
    if (data_status !== 'text') e.data = parsed;
    return { event: e, readable, data_status, alerts, near: fmt.attachReadable(near) };
  }));

  // ---- investigations
  app.get('/investigations', ...h('read', async (req) => {
    const rows = await ch.query(`SELECT investigation_id, title, status, severity, created_by, created_ts, updated_by, updated_ts, length(alert_ids) AS alerts
      FROM siem.investigations FINAL ORDER BY updated_ts DESC LIMIT 100`);
    return { rows };
  }));
  app.get('/investigations/:id', ...h('read', async (req) => {
    const i = (await ch.query('SELECT * FROM siem.investigations FINAL WHERE investigation_id = {id:String}', { id: req.params.id }))[0];
    if (!i) return { __status: 404, error: 'not found' };
    i.notes = safeJson(i.notes) || [];
    const alerts = i.alert_ids.length ? await ch.query('SELECT alert_id, ts, rule_id, level, description, asset_id, hostname, src_ip FROM siem.alerts WHERE alert_id IN {ids:Array(String)} ORDER BY ts', { ids: i.alert_ids }) : [];
    return { investigation: i, alerts };
  }));
  app.post('/investigations', ...h('investigate', async (req) => {
    const b = req.body || {};
    const title = String(b.title || '').trim().slice(0, 200);
    if (!title) return { __status: 400, error: 'title required' };
    const ids = (Array.isArray(b.alert_ids) ? b.alert_ids : []).map(String).slice(0, 100);
    const sev = ids.length ? Number((await ch.query('SELECT max(level) AS m FROM siem.alerts WHERE alert_id IN {ids:Array(String)}', { ids }))[0].m) : 0;
    const id = 'inv-' + crypto.randomBytes(5).toString('hex'); const now = ch.ts(new Date());
    const notes = b.note ? [{ ts: now, user: req.user.name, text: String(b.note).slice(0, 2000) }] : [];
    await ch.insert('investigations', [{ investigation_id: id, title, status: 'open', severity: sev, created_by: req.user.name, created_ts: now, updated_by: req.user.name,
      updated_ts: now, alert_ids: ids, event_ids: [], notes: JSON.stringify(notes) }]);
    audit.log(req, 'investigation.create', id, title);
    return { investigation_id: id };
  }));
  app.post('/investigations/:id', ...h('investigate', async (req) => {
    const cur = (await ch.query('SELECT * FROM siem.investigations FINAL WHERE investigation_id = {id:String}', { id: req.params.id }))[0];
    if (!cur) return { __status: 404, error: 'not found' };
    const b = req.body || {}; const now = ch.ts(new Date());
    const notes = safeJson(cur.notes) || [];
    if (b.note) notes.push({ ts: now, user: req.user.name, text: String(b.note).slice(0, 2000) });
    const alertIds = Array.from(new Set(cur.alert_ids.concat((Array.isArray(b.add_alert_ids) ? b.add_alert_ids : []).map(String)))).slice(0, 200);
    const status = ['open', 'in_progress', 'closed'].includes(b.status) ? b.status : cur.status;
    await ch.insert('investigations', [{ ...cur, status, alert_ids: alertIds, notes: JSON.stringify(notes.slice(-100)), updated_by: req.user.name, updated_ts: now }]);
    audit.log(req, 'investigation.update', req.params.id, status);
    return { ok: true };
  }));

  // ---- overview
  app.get('/dashboards/overview', ...h('read', async (req) => {
    const t = timeRange(req); const dem = req.query.demo === 'hide' ? 'AND synthetic = 0' : req.query.demo === 'only' ? 'AND synthetic = 1' : '';
    const p = t.params;
    const rng = (c) => `${c} >= {t_from:DateTime64(3)} AND ${c} <= {t_to:DateTime64(3)}`;
    const [k, vul, vol, lag, dl, alv, tac, rul, ast, fam, comp, heat, rsk, srcs] = await Promise.all([
      ch.query(`SELECT (SELECT count() FROM siem.events WHERE ${rng('ts')} ${dem}) AS events,
        (SELECT count() FROM siem.alerts WHERE ${rng('ts')} ${dem}) AS alerts,
        (SELECT countIf(level >= 13) FROM siem.alerts WHERE ${rng('ts')} ${dem}) AS critical_alerts,
        (SELECT countIf(level >= 10 AND level < 13) FROM siem.alerts WHERE ${rng('ts')} ${dem}) AS high_alerts,
        (SELECT uniqExact(ioc_value) FROM siem.ioc_matches WHERE ${rng('ts')} ${dem}) AS ioc,
        (SELECT countIf(ls > now() - INTERVAL 7 DAY) FROM (SELECT asset_id, max(last_seen) AS ls FROM siem.assets GROUP BY asset_id)) AS assets_active_7d,
        (SELECT uniqExact(asset_id) FROM siem.assets) AS assets,
        (SELECT count() FROM siem.fim_events WHERE ${rng('ts')} AND is_baseline = 0 ${dem}) AS fim_changes,
        (SELECT count() FROM siem.config_risks WHERE ${rng('ts')} ${dem}) AS risks`, p),
      ch.query("SELECT severity AS k, uniqExact(finding_id) AS n FROM siem.vuln_state WHERE 1 GROUP BY k"),
      ch.query(`SELECT toStartOfInterval(ts, INTERVAL {b:UInt32} SECOND) AS t, ${bandExpr('severity')} AS band, count() AS n FROM siem.events WHERE ${rng('ts')} ${dem} GROUP BY t, band ORDER BY t`, { ...p, b: t.bucket }),
      ch.query('SELECT dateDiff(\'second\', max(ingest_ts), now64(3)) AS lag_s, max(ingest_ts) AS last_ingest FROM siem.events'),
      ch.query("SELECT count() AS n FROM siem.dead_letters WHERE received_at > now() - INTERVAL 1 DAY"),
      ch.query(`SELECT toStartOfInterval(ts, INTERVAL {b:UInt32} SECOND) AS t, ${bandExpr('level')} AS band, count() AS n FROM siem.alerts WHERE ${rng('ts')} ${dem} GROUP BY t, band ORDER BY t`, { ...p, b: t.bucket }),
      ch.query(`SELECT arrayJoin(mitre_tactics) AS k, count() AS n FROM siem.alerts WHERE ${rng('ts')} ${dem} GROUP BY k ORDER BY n DESC LIMIT 12`, p),
      ch.query(`SELECT rule_id AS k, any(description) AS label, max(level) AS level, count() AS n FROM siem.alerts WHERE ${rng('ts')} ${dem} GROUP BY k ORDER BY n DESC LIMIT 8`, p),
      ch.query(`SELECT asset_id AS k, any(hostname) AS label, count() AS n, max(level) AS level FROM siem.alerts WHERE ${rng('ts')} ${dem} GROUP BY k ORDER BY n DESC LIMIT 8`, p),
      ch.query(`SELECT family AS k, count() AS n FROM siem.events WHERE ${rng('ts')} ${dem} GROUP BY k ORDER BY n DESC LIMIT 12`, p),
      ch.query(`SELECT arrayJoin(arrayDistinct(arrayMap(x -> multiIf(startsWith(x, 'pci_dss'), 'PCI DSS', startsWith(x, 'gdpr'), 'GDPR', startsWith(x, 'hipaa'), 'HIPAA', startsWith(x, 'nist'), 'NIST 800-53', startsWith(x, 'tsc'), 'TSC', 'other'), compliance))) AS k, count() AS n
        FROM siem.alerts WHERE ${rng('ts')} ${dem} GROUP BY k HAVING k != 'other' ORDER BY n DESC`, p),
      ch.query(`SELECT toDayOfWeek(ts) AS d, toHour(ts) AS hr, count() AS n FROM siem.alerts WHERE ${rng('ts')} ${dem} GROUP BY d, hr`, p),
      ch.query(`SELECT severity AS k, count() AS n FROM (SELECT check_id, resource_kind, resource_name, namespace, argMax(severity, ts) AS severity FROM siem.config_risks GROUP BY check_id, resource_kind, resource_name, namespace) GROUP BY k`),
      ch.query(`SELECT src_ip AS k, count() AS n, max(level) AS level FROM siem.alerts WHERE ${rng('ts')} ${dem} AND src_ip != '' GROUP BY k ORDER BY n DESC LIMIT 8`, p),
    ]);
    // previous window of the same length, for "vs previous period" deltas on the KPI tiles
    const span = Date.parse(t.to.replace(' ', 'T') + 'Z') - Date.parse(t.from.replace(' ', 'T') + 'Z'); const pf = ch.ts(new Date(Date.parse(t.from.replace(' ', 'T') + 'Z') - span));
    const pp = { t_from: pf, t_to: t.from };
    const prev = (await ch.query(`SELECT (SELECT count() FROM siem.events WHERE ${rng('ts')} ${dem}) AS events, (SELECT count() FROM siem.alerts WHERE ${rng('ts')} ${dem}) AS alerts,
        (SELECT countIf(level >= 13) FROM siem.alerts WHERE ${rng('ts')} ${dem}) AS critical_alerts, (SELECT countIf(level >= 10 AND level < 13) FROM siem.alerts WHERE ${rng('ts')} ${dem}) AS high_alerts,
        (SELECT uniqExact(ioc_value) FROM siem.ioc_matches WHERE ${rng('ts')} ${dem}) AS ioc, (SELECT count() FROM siem.fim_events WHERE ${rng('ts')} AND is_baseline = 0 ${dem}) AS fim_changes`, pp))[0];
    const queue = await ch.query(`SELECT a.alert_id AS alert_id, a.ts AS ts, a.level AS level, a.description AS description, a.hostname AS hostname, a.asset_id AS asset_id, a.mitre_ids AS mitre_ids, a.src_ip AS src_ip, a.synthetic AS synthetic
        FROM siem.alerts AS a LEFT JOIN (SELECT alert_id, argMax(status, updated_ts) AS status FROM siem.alert_status GROUP BY alert_id) AS s ON a.alert_id = s.alert_id
        WHERE ${rng('a.ts')} ${dem.replace('synthetic', 'a.synthetic')} AND a.level >= 10 AND coalesce(nullIf(s.status, ''), 'new') = 'new' ORDER BY a.level DESC, a.ts DESC LIMIT 6`, p);
    const since = (await ch.query('SELECT min(ts) AS t FROM siem.events'))[0].t;
    return { range: t, previous: prev, previous_from: pf, data_since: since, queue, kpis: k[0], vulnBySeverity: vul, volume: vol, lag: lag[0], deadLetters24h: Number(dl[0].n),
      alertVolume: alv, tactics: tac, rules: rul, assets: ast, families: fam, compliance: comp, heat, riskBySeverity: rsk, srcs };
  }));
};

function safeJson(s) { try { return JSON.parse(s); } catch { return null; } }
module.exports.safeJson = safeJson;
